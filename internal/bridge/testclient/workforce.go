package testclient

import (
	"context"
	"encoding/base64"
	"encoding/json"

	"github.com/Tanver-Hasan/sigilen-agentd/internal/bridge/credkey"
)

// Seal encrypts one password of a request. subject is the login exactly as
// sent, or the object_guid of a reset.
func (c *Client) Seal(key credkey.PublicKey, jti, subject, password string) (Password, error) {
	info, err := credkey.Info(c.ConnectorID, c.Issuer)
	if err != nil {
		return Password{}, err
	}
	aad, err := credkey.AAD(jti, subject)
	if err != nil {
		return Password{}, err
	}
	enc, ct, err := credkey.Seal(key.Public, info, aad, []byte(password))
	if err != nil {
		return Password{}, err
	}
	b64 := base64.RawURLEncoding.EncodeToString
	return Password{KID: key.KID, Enc: b64(enc), CT: b64(ct), KEM: credkey.KEMID, KDF: credkey.KDFID, AEAD: credkey.AEADID}, nil
}

// ChangePassword performs one POST /v1/change-password.
func (c *Client) ChangePassword(ctx context.Context, key credkey.PublicKey, login, oldPassword, newPassword string) (int, []byte, error) {
	jti := NewJTI()
	o, err := c.Seal(key, jti, login, oldPassword)
	if err != nil {
		return 0, nil, err
	}
	n, err := c.Seal(key, jti, login, newPassword)
	if err != nil {
		return 0, nil, err
	}
	return c.postJSON(ctx, "/v1/change-password", jti, map[string]any{"login": login, "old_password": o, "new_password": n})
}

// ResetPassword performs one POST /v1/reset-password.
func (c *Client) ResetPassword(ctx context.Context, key credkey.PublicKey, objectGUID, newPassword string) (int, []byte, error) {
	jti := NewJTI()
	n, err := c.Seal(key, jti, objectGUID, newPassword)
	if err != nil {
		return 0, nil, err
	}
	return c.postJSON(ctx, "/v1/reset-password", jti, map[string]any{"object_guid": objectGUID, "new_password": n})
}

// DirectoryChanges performs one POST /v1/directory-changes with the request
// members in.
func (c *Client) DirectoryChanges(ctx context.Context, in map[string]any) (int, []byte, error) {
	return c.postJSON(ctx, "/v1/directory-changes", NewJTI(), in)
}

func (c *Client) postJSON(ctx context.Context, path, jti string, in any) (int, []byte, error) {
	body, err := json.Marshal(in)
	if err != nil {
		return 0, nil, err
	}
	return c.Post(ctx, path, body, jti)
}
