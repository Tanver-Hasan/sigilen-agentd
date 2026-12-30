package bridge

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/bridge/ldapconn"
)

// Results of a password write that credential checks do not have.
const (
	// ResultPasswordRejected: the directory refused the new password;
	// PasswordResult.Reason says why as far as the bridge can tell.
	ResultPasswordRejected = "password_rejected"
	// ResultNotPermitted: this account's password may not be written this
	// way ("User cannot change password", a protected administrator, or the
	// connector's account lacks the right).
	ResultNotPermitted = "not_permitted"
	// ResultOutcomeUnknown: the connection broke after the write was sent.
	// The password may have changed. Nothing is retried.
	ResultOutcomeUnknown = "outcome_unknown"
	// ResultNotSupported: not Active Directory, or not over LDAPS.
	ResultNotSupported = "not_supported"
)

// PasswordResults is the closed set of password write results.
var PasswordResults = []string{
	ResultOK, ResultInvalidCredentials, ResultNotFound, ResultAmbiguous, ResultAccountDisabled, ResultAccountLocked,
	ResultAccountExpired, ResultLogonNotPermitted, ResultPasswordRejected, ResultNotPermitted, ResultOutcomeUnknown,
	ResultNotSupported, ResultDirectoryDown, ResultThrottled,
}

// Reasons of password_rejected. Active Directory gives one code for every
// policy failure (ERROR_PASSWORD_RESTRICTION), so the bridge compares the
// new password with the policy it can read and names the first rule that
// fails.
const (
	RejectTooShort  = "too_short"
	RejectTooRecent = "too_recent"
	RejectTooSimple = "too_simple"
	// RejectUsedOrBanned: every readable rule passes, so it is the password
	// history or a password filter (a banned-password list).
	RejectUsedOrBanned = "used_or_banned"
	// RejectPolicy: the policy could not be read.
	RejectPolicy = "policy"
)

// PasswordPolicy is the directory's password policy for one user: what a
// person needs to know to choose a password that is accepted.
type PasswordPolicy struct {
	MinLength     int  `json:"min_length"`
	History       int  `json:"history"`
	MinAgeSeconds int  `json:"min_age_seconds"`
	Complexity    bool `json:"complexity"`
}

// PasswordResult is a completed password change or reset.
type PasswordResult struct {
	Result            string
	Reason            string // only for password_rejected
	Policy            *PasswordPolicy
	DirectoryKind     string
	RetryAfterSeconds int
	AccountRef        string // as in VerifyResult
}

// uac bits and attributes the password writes look at.
const passwordComplexityBit = 0x1 // pwdProperties DOMAIN_PASSWORD_COMPLEX

var passwordStateAttributes = []string{
	"userAccountControl", "accountExpires", "pwdLastSet", "sAMAccountName", "displayName", "adminCount",
}

// changeRequest is one password change by the user.
type changeRequest struct {
	n        normalizedVerify
	old, new []byte
}

func acquire(g *rateGate) (func(), error) {
	release, limited := g.acquire()
	switch limited {
	case "rate_limited":
		return nil, ErrVerifyRateLimited
	case "busy":
		return nil, ErrVerifyBusy
	}
	return release, nil
}

// passwordWrite runs one write under the shared gate and logs its one
// event: route, result, reason, duration. Never a login, DN, id, password
// or ciphertext.
func (s *Server) passwordWrite(log *slog.Logger, event string, run func() *PasswordResult) (*PasswordResult, error) {
	release, err := acquire(s.gate)
	if err != nil {
		return nil, err
	}
	defer release()
	start := s.now()
	res := run()
	fields := []any{"result", res.Result, "duration_ms", s.now().Sub(start).Milliseconds(), "directory_kind", res.DirectoryKind}
	if res.Reason != "" {
		fields = append(fields, "reason", res.Reason)
	}
	log.Info(event, fields...)
	return res, nil
}

func newPasswordOK(p []byte) bool {
	if len(p) == 0 || len(p) > 1024 || !utf8.Valid(p) {
		return false
	}
	for _, r := range string(p) {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// changePassword sets a new password as the user's own change: the old
// password is the authority, not the connector's account. A wrong old
// password counts in the same failure budget as a failed sign-in, so this
// route is no second way to guess.
func (s *Server) changePassword(ctx context.Context, req changeRequest) *PasswordResult {
	res := &PasswordResult{Result: ResultDirectoryDown, DirectoryKind: KindUnknown}
	if s.cfg.LDAP.tlsMode != ldapconn.ModeLDAPS {
		res.Result = ResultNotSupported
		return res
	}
	opened, err := s.cred.OpenSession(ctx)
	if err != nil {
		return res
	}
	defer opened.Close()
	ri, err := s.rootInfo(ctx, opened.RootDSE)
	if err != nil {
		return res
	}
	res.DirectoryKind = ri.kind
	sess, ok := opened.(ldapconn.PasswordSession)
	if !ok || ri.kind != KindActiveDirectory {
		res.Result = ResultNotSupported
		return res
	}
	found, err := s.findUser(ctx, sess, req.n, ri.kind)
	switch {
	case errors.Is(err, errUserNotFound):
		// The same work as a wrong password (see equalise).
		s.equalise(ctx)
		res.Result = ResultNotFound
		return res
	case errors.Is(err, errUserAmbiguous):
		res.Result = ResultAmbiguous
		return res
	case err != nil:
		return res
	}
	defer func() {
		if s.refs != nil && found.acctID != "" && res.Result != ResultOK && res.Result != ResultDirectoryDown {
			res.AccountRef = s.refs.Ref(found.acctID)
		}
	}()
	if found.smartcard {
		s.equalise(ctx)
		res.Result = ResultLogonNotPermitted
		return res
	}
	budget := s.userBudget(ctx, sess, ri, found.psoDN)
	key := s.throttle.key(found.dn)
	if wait, ok := s.throttle.begin(key, budget); !ok {
		res.Result = ResultThrottled
		res.RetryAfterSeconds = max(1, int((wait+time.Second-1)/time.Second))
		return res
	}
	wrong := false
	defer func() { s.throttle.end(key, wrong, res.Result == ResultOK, budget) }()

	state, err := readEntry(ctx, sess, found.dn, passwordStateAttributes)
	if err != nil {
		return res
	}
	if refused := s.passwordState(state); refused != "" {
		res.Result = refused
		return res
	}
	policy := s.passwordPolicy(ctx, sess, ri, found.psoDN)
	res.Policy = policy
	werr := sess.ChangePassword(ctx, found.dn, req.old, req.new)
	res.Result = mapPasswordError(werr, true)
	// An unknown outcome may have been a wrong old password that the
	// directory counted: count it too.
	wrong = res.Result == ResultInvalidCredentials || res.Result == ResultOutcomeUnknown
	if res.Result == ResultPasswordRejected {
		res.Reason = rejectReason(req.new, policy, state, s.now())
	}
	return res
}

// resetPassword sets a new password without the old one, with the separate
// password_reset account. The Worker calls it only after the person proved
// a second factor; the bridge refuses the accounts that must never be
// reached this way whatever the Worker says.
func (s *Server) resetPassword(ctx context.Context, uuid string, newPassword []byte) *PasswordResult {
	res := &PasswordResult{Result: ResultDirectoryDown, DirectoryKind: KindUnknown}
	opened, err := s.reset.OpenSession(ctx)
	if err != nil {
		return res
	}
	defer opened.Close()
	ri, err := s.rootInfo(ctx, opened.RootDSE)
	if err != nil {
		return res
	}
	res.DirectoryKind = ri.kind
	sess, ok := opened.(ldapconn.PasswordSession)
	if !ok || ri.kind != KindActiveDirectory || s.cfg.LDAP.tlsMode != ldapconn.ModeLDAPS {
		res.Result = ResultNotSupported
		return res
	}
	idFilter, err := resolveIDFilter(uuid, ri.kind)
	if err != nil {
		return res
	}
	entries, _, err := sess.SearchAll(ctx, ldapconn.SearchRequest{
		BaseDN: s.cfg.LDAP.BaseDN, Scope: ldapconn.ScopeSub, Filter: "(&" + s.cfg.UserFilter + idFilter + ")",
		Attributes: append([]string{"msDS-ResultantPSO"}, passwordStateAttributes...), PageSize: 2, MaxBytes: verifyEntryMaxSize,
	}, 1)
	if err != nil {
		return res
	}
	if len(entries) == 0 || entries[0].DN == "" {
		res.Result = ResultNotFound
		return res
	}
	user := &entries[0]
	// adminCount 1 marks a member of a protected group (Domain Admins and
	// the like). An unreadable or malformed value is refused as well.
	if v, ok := firstValue(user, "adminCount"); ok && strings.TrimSpace(v) != "0" {
		res.Result = ResultNotPermitted
		return res
	}
	if refused := s.passwordState(user); refused != "" {
		res.Result = refused
		return res
	}
	if smartcardRequired(user) {
		res.Result = ResultLogonNotPermitted
		return res
	}
	psoDN, _ := firstValue(user, "msDS-ResultantPSO")
	res.Policy = s.passwordPolicy(ctx, sess, ri, psoDN)
	res.Result = mapPasswordError(sess.ResetPassword(ctx, user.DN, newPassword), false)
	if res.Result == ResultPasswordRejected {
		res.Reason = rejectReason(newPassword, res.Policy, user, s.now())
	}
	return res
}

// passwordState refuses an account that is disabled or expired: a new
// password would not let it sign in. Unreadable state is refused (fail
// closed).
func (s *Server) passwordState(e *ldapconn.Entry) string {
	enabled, known := adAccountEnabled(e, s.now())
	switch {
	case enabled:
		return ""
	case !known:
		return ResultNotPermitted
	}
	if v, ok := firstValue(e, "userAccountControl"); ok {
		if uac, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil && uac&uacAccountDisable == 0 {
			return ResultAccountExpired
		}
	}
	return ResultAccountDisabled
}

// passwordPolicy reads the password policy that applies to the user: the
// fine-grained policy when it is readable, otherwise the domain's; nil when
// neither is. It is a few integers and only explains a refusal: the
// directory decides.
func (s *Server) passwordPolicy(ctx context.Context, sess ldapconn.Session, ri *rootInfo, psoDN string) *PasswordPolicy {
	if psoDN != "" {
		attrs := []string{"msDS-MinimumPasswordLength", "msDS-PasswordHistoryLength", "msDS-MinimumPasswordAge", "msDS-PasswordComplexityEnabled"}
		if e, err := readEntry(ctx, sess, psoDN, attrs); err == nil {
			if p := parsePasswordPolicy(e, attrs); p != nil {
				return p
			}
		}
		return nil // the domain's numbers would be wrong for this user
	}
	head := nearestNC(ri.ncs, s.cfg.LDAP.baseDN)
	if head == nil {
		return nil
	}
	attrs := []string{"minPwdLength", "pwdHistoryLength", "minPwdAge", "pwdProperties"}
	e, err := readEntry(ctx, sess, head.String(), attrs)
	if err != nil {
		return nil
	}
	return parsePasswordPolicy(e, attrs)
}

func parsePasswordPolicy(e *ldapconn.Entry, attrs []string) *PasswordPolicy {
	num := func(name string) (int, bool) {
		v, ok := firstValue(e, name)
		if !ok {
			return 0, false
		}
		n, err := strconv.Atoi(strings.TrimSpace(v))
		return n, err == nil && n >= 0
	}
	length, ok1 := num(attrs[0])
	history, ok2 := num(attrs[1])
	if !ok1 || !ok2 {
		return nil
	}
	p := &PasswordPolicy{MinLength: length, History: history}
	if v, ok := firstValue(e, attrs[2]); ok {
		if d, ok := adInterval(v); ok {
			p.MinAgeSeconds = int(d / time.Second)
		}
	}
	if v, ok := firstValue(e, attrs[3]); ok {
		if strings.EqualFold(v, "TRUE") {
			p.Complexity = true
		} else if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
			p.Complexity = n&passwordComplexityBit != 0
		}
	}
	return p
}

// win32Code is the leading Win32 error of an Active Directory modify
// diagnostic ("0000052D: SvcErr: ...").
var win32Code = regexp.MustCompile(`^\s*([0-9A-Fa-f]{8}):`)

// mapPasswordError maps the outcome of a password write. The Win32 codes:
// 0x56 ERROR_INVALID_PASSWORD (the old password is wrong), 0x52D
// ERROR_PASSWORD_RESTRICTION (policy), 0x775 ERROR_ACCOUNT_LOCKED_OUT, 0x5
// ERROR_ACCESS_DENIED, 0x533 ERROR_ACCOUNT_DISABLED, 0x1F
// ERROR_GEN_FAILURE (the connection is not secure enough).
func mapPasswordError(err error, own bool) string {
	if err == nil {
		return ResultOK
	}
	var me *ldapconn.ModifyError
	switch {
	case errors.Is(err, ldapconn.ErrOutcomeUnknown):
		return ResultOutcomeUnknown
	case errors.Is(err, ldapconn.ErrPasswordNeedsLDAPS):
		return ResultNotSupported
	case !errors.As(err, &me):
		return ResultDirectoryDown
	}
	if m := win32Code.FindStringSubmatch(me.Diagnostic); m != nil {
		switch strings.ToUpper(m[1]) {
		case "00000056":
			if own {
				return ResultInvalidCredentials
			}
		case "0000052D":
			return ResultPasswordRejected
		case "00000775":
			return ResultAccountLocked
		case "00000533":
			return ResultAccountDisabled
		case "00000005", "00002098":
			return ResultNotPermitted
		case "0000001F":
			return ResultNotSupported
		}
	}
	switch me.Code {
	case ldap.LDAPResultConstraintViolation:
		// Without a readable code the cause is unknown. For a change count
		// it as a wrong old password, so that no guess goes uncounted.
		if own {
			return ResultInvalidCredentials
		}
		return ResultPasswordRejected
	case ldap.LDAPResultInsufficientAccessRights:
		return ResultNotPermitted
	case ldap.LDAPResultUnavailableCriticalExtension:
		return ResultNotSupported
	case ldap.LDAPResultUnwillingToPerform:
		return ResultPasswordRejected
	case ldap.LDAPResultNoSuchObject:
		return ResultNotFound
	default:
		return ResultDirectoryDown
	}
}

// rejectReason names the first readable policy rule the new password fails.
func rejectReason(password []byte, p *PasswordPolicy, user *ldapconn.Entry, now time.Time) string {
	if p == nil {
		return RejectPolicy
	}
	if len(utf16.Encode([]rune(string(password)))) < p.MinLength {
		return RejectTooShort
	}
	// pwdLastSet 0 ("must change at next logon") lifts the minimum age.
	if v, ok := firstValue(user, "pwdLastSet"); ok && p.MinAgeSeconds > 0 {
		if set, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil && set > 0 && set < math.MaxInt64 &&
			fileTime(set).Add(time.Duration(p.MinAgeSeconds)*time.Second).After(now) {
			return RejectTooRecent
		}
	}
	if p.Complexity && tooSimple(string(password), user) {
		return RejectTooSimple
	}
	return RejectUsedOrBanned
}

// tooSimple is the documented "Password must meet complexity requirements"
// rule: characters of three of five categories, and neither the account
// name nor a part of the display name of three or more characters in it.
func tooSimple(password string, user *ldapconn.Entry) bool {
	var upper, lower, digit, symbol, other bool
	for _, r := range password {
		switch {
		case r >= '0' && r <= '9':
			digit = true
		case unicode.IsUpper(r) || unicode.IsTitle(r):
			upper = true
		case unicode.IsLower(r):
			lower = true
		case unicode.IsLetter(r):
			other = true
		default:
			symbol = true
		}
	}
	n := 0
	for _, b := range []bool{upper, lower, digit, symbol, other} {
		if b {
			n++
		}
	}
	if n < 3 {
		return true
	}
	folded := strings.ToLower(password)
	if v, ok := firstValue(user, "sAMAccountName"); ok && utf8.RuneCountInString(v) >= 3 && strings.Contains(folded, strings.ToLower(v)) {
		return true
	}
	if v, ok := firstValue(user, "displayName"); ok {
		for _, part := range strings.FieldsFunc(v, func(r rune) bool { return strings.ContainsRune(",.-_ #\t", r) }) {
			if utf8.RuneCountInString(part) >= 3 && strings.Contains(folded, strings.ToLower(part)) {
				return true
			}
		}
	}
	return false
}
