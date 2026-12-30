package bridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/bridge/ldapconn"
	"github.com/Tanver-Hasan/sigilen-agentd/internal/bridge/reqauth"
)

type changeRequestBody struct {
	Login           string        `json:"login"`
	LoginAttributes []string      `json:"login_attributes"`
	OldPassword     *passwordBody `json:"old_password"`
	NewPassword     *passwordBody `json:"new_password"`
}

type resetRequestBody struct {
	ObjectGUID  string        `json:"object_guid"`
	NewPassword *passwordBody `json:"new_password"`
}

type passwordResponseBody struct {
	Result            string              `json:"result"`
	Reason            string              `json:"reason,omitempty"`
	Policy            *PasswordPolicy     `json:"policy,omitempty"`
	RetryAfterSeconds int                 `json:"retry_after_seconds,omitempty"`
	AccountRef        string              `json:"account_ref,omitempty"`
	Directory         verifyDirectoryBody `json:"directory"`
}

// decodeStrict decodes one JSON document with no unknown members. It
// returns a log-only reason, "" on success.
func decodeStrict(body []byte, v any) string {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return "malformed_json"
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return "trailing_data"
	}
	return ""
}

// routeReply writes the answers the newer POST routes share: a refusal
// before the work ran (reason or err), or the encoded result.
func routeReply(w http.ResponseWriter, log *slog.Logger, reqID, event, reason string, err error, body any) {
	status, code, retry := http.StatusBadRequest, "invalid_request", ""
	var br *badRequest
	switch {
	case reason != "":
	case errors.As(err, &br):
		reason = br.reason
	case errors.Is(err, ErrVerifyRateLimited):
		status, code, reason, retry = http.StatusTooManyRequests, "rate_limited", "rate_limited", "5"
	case errors.Is(err, ErrVerifyBusy):
		status, code, reason, retry = http.StatusServiceUnavailable, "busy", "busy", "1"
	case err != nil:
		status, code, reason = http.StatusServiceUnavailable, "not_configured", "not_configured"
	default:
		b, err := json.Marshal(body)
		if err != nil || len(b) > maxResponseBytes {
			log.Error(event + "_encode_failed")
			writeError(w, http.StatusInternalServerError, "internal_error", reqID)
			return
		}
		writeRaw(w, http.StatusOK, b)
		return
	}
	log.Warn(event+"_rejected", "reason", reason)
	if retry != "" {
		w.Header().Set("Retry-After", retry)
	}
	writeError(w, status, code, reqID)
}

func passwordResponse(r *PasswordResult) passwordResponseBody {
	return passwordResponseBody{Result: r.Result, Reason: r.Reason, Policy: r.Policy, RetryAfterSeconds: r.RetryAfterSeconds,
		AccountRef: r.AccountRef, Directory: verifyDirectoryBody{Kind: r.DirectoryKind}}
}

func (s *Server) handleChangePassword(ctx context.Context, w http.ResponseWriter, log *slog.Logger, reqID string, verified *reqauth.Verified) {
	const event = "bridge_change_password"
	if s.keys == nil || s.cred == nil || len(s.cfg.LoginAttributes) == 0 {
		routeReply(w, log, reqID, event, "", ErrVerifyNotConfigured, nil)
		return
	}
	var in changeRequestBody
	if reason := decodeStrict(verified.Body, &in); reason != "" {
		routeReply(w, log, reqID, event, reason, nil, nil)
		return
	}
	oldPassword, reason := s.openSealed(in.OldPassword, verified.JTI, in.Login)
	defer clear(oldPassword)
	var newPassword []byte
	if reason == "" {
		newPassword, reason = s.openSealed(in.NewPassword, verified.JTI, in.Login)
	}
	defer clear(newPassword)
	if reason == "" && (!newPasswordOK(newPassword) || bytes.Equal(oldPassword, newPassword)) {
		reason = "bad_new_password"
	}
	if reason != "" {
		routeReply(w, log, reqID, event, reason, nil, nil)
		return
	}
	n, err := s.normalizeVerify(VerifyRequest{Login: in.Login, LoginAttributes: in.LoginAttributes, Password: oldPassword, Attributes: []string{}})
	if err != nil {
		routeReply(w, log, reqID, event, "", err, nil)
		return
	}
	res, err := s.passwordWrite(log, event, func() *PasswordResult {
		return s.changePassword(ctx, changeRequest{n: n, old: oldPassword, new: newPassword})
	})
	if err != nil {
		routeReply(w, log, reqID, event, "", err, nil)
		return
	}
	routeReply(w, log, reqID, event, "", nil, passwordResponse(res))
}

func (s *Server) handleResetPassword(ctx context.Context, w http.ResponseWriter, log *slog.Logger, reqID string, verified *reqauth.Verified) {
	const event = "bridge_reset_password"
	if s.keys == nil || s.reset == nil {
		routeReply(w, log, reqID, event, "", ErrVerifyNotConfigured, nil)
		return
	}
	var in resetRequestBody
	reason := decodeStrict(verified.Body, &in)
	uuid, ok := ldapconn.CanonicalUUID(in.ObjectGUID)
	if reason == "" && !ok {
		reason = "bad_object_guid"
	}
	var newPassword []byte
	if reason == "" {
		newPassword, reason = s.openSealed(in.NewPassword, verified.JTI, in.ObjectGUID)
	}
	defer clear(newPassword)
	if reason == "" && !newPasswordOK(newPassword) {
		reason = "bad_new_password"
	}
	if reason != "" {
		routeReply(w, log, reqID, event, reason, nil, nil)
		return
	}
	res, err := s.passwordWrite(log, event, func() *PasswordResult { return s.resetPassword(ctx, uuid, newPassword) })
	if err != nil {
		routeReply(w, log, reqID, event, "", err, nil)
		return
	}
	routeReply(w, log, reqID, event, "", nil, passwordResponse(res))
}
