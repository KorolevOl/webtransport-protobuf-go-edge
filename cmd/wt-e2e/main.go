// cmd/wt-e2e — E2E: Go WebTransport-клиент → edge (H3/QUIC, ALPN h3) → Node.
//
// Pre-req: Node на 127.0.0.1:8444, edge на 127.0.0.1:9443.
// exit 0 = GREEN · exit 1 = FAIL (log.Fatalf).

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"os"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/quic-go/quic-go"
	wt "github.com/quic-go/webtransport-go"

	authv1 "awp/gen/auth/v1"
	envv1 "awp/gen/common/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

var (
	passed int
	email  = fmt.Sprintf("go+e2e+%d@example.com", time.Now().UnixNano())
	pwd    = "strongpass-42"
)

func main() {
	if err := run(); err != nil {
		log.Fatalf("E2E FAIL: %v", err)
	}
	log.Printf("E2E GREEN: QUIC/H3/WT (ALPN h3) → edge → Node — %d проверок", passed)
}

func ok(name string) {
	passed++
	log.Printf("  ok   %s", name)
}

func fail(name, detail string) error {
	log.Printf("  FAIL %s — %s", name, detail)
	return fmt.Errorf("%s: %s", name, detail)
}

func run() error {
	tlsCfg, err := loadTLS()
	if err != nil {
		return err
	}
	ctl := &wt.Transport{
		ApplicationProtocols: []string{"awp-v1"},
		TLSClientConfig:      tlsCfg,
		QUICConfig: &quic.Config{
			EnableDatagrams:                  true,
			EnableStreamResetPartialDelivery: true,
		},
	}
	defer ctl.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, sess, err := ctl.Dial(ctx, "https://localhost:9443/awp", nil)
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer sess.CloseWithError(0, "")
	log.Printf("WT session up: protocol=%s", sess.SessionState().ApplicationProtocol)

	var refreshToken, loginRefresh string

	// ── 1. register → session ──
	regEnv := &envv1.Envelope{
		MessageId: "e2e-1", SentAt: timestamppb.New(time.Now()), ProtocolVersion: 1,
		Payload: &envv1.Envelope_RegisterRequest{
			RegisterRequest: &authv1.RegisterRequest{Email: email, Password: pwd, DisplayName: "Go-E2E"},
		},
	}
	regResp, err := call(sess, regEnv)
	if err != nil {
		return err
	}
	regP, isP := regResp.GetPayload().(*envv1.Envelope_RegisterResponse)
	if !isP {
		return fail("register: type", fmt.Sprintf("got %T", regResp.GetPayload()))
	}
	if regP.RegisterResponse.GetSession() != nil {
		ok("register: outcome=session")
		refreshToken = regP.RegisterResponse.GetSession().GetTokens().GetRefreshToken()
		if refreshToken == "" {
			return fail("register: refreshToken", "empty")
		}
	} else if e := regP.RegisterResponse.GetError(); e != nil {
		return fail("register: unexpected error", fmt.Sprintf("%d %s", e.GetCode(), e.GetMessage()))
	} else {
		return fail("register: outcome", "nil")
	}

	// ── 2. login → session ──
	loginEnv := &envv1.Envelope{
		MessageId: "e2e-2", SentAt: timestamppb.New(time.Now()), ProtocolVersion: 1,
		Payload: &envv1.Envelope_LoginRequest{
			LoginRequest: &authv1.LoginRequest{Email: email, Password: pwd},
		},
	}
	loginResp, err := call(sess, loginEnv)
	if err != nil {
		return err
	}
	loginP, isP2 := loginResp.GetPayload().(*envv1.Envelope_LoginResponse)
	if !isP2 {
		return fail("login: type", fmt.Sprintf("got %T", loginResp.GetPayload()))
	}
	if loginP.LoginResponse.GetSession() != nil {
		ok("login: outcome=session")
		loginRefresh = loginP.LoginResponse.GetSession().GetTokens().GetRefreshToken()
	} else if e := loginP.LoginResponse.GetError(); e != nil {
		return fail("login: unexpected error", fmt.Sprintf("%d %s", e.GetCode(), e.GetMessage()))
	} else {
		return fail("login: outcome", "nil")
	}

	// ── 3. refresh (login token) → tokens ──
	tok, err := refreshCall(sess, loginRefresh)
	if err != nil {
		return err
	}
	if tok == nil {
		return fail("refresh: tokens", "nil (error outcome)")
	}
	ok("refresh: outcome=tokens")
	refreshToken = tok.GetRefreshToken()

	// ── 4. OLD refresh → INVALID_TOKEN(3) ──
	rr, err := refreshRaw(sess, loginRefresh)
	if err != nil {
		return err
	}
	if e := rr.RefreshResponse.GetError(); e != nil { // helper via getter below
		if e.GetCode() == authv1.AuthErrorCode_AUTH_ERROR_CODE_INVALID_TOKEN {
			ok("refresh(OLD): INVALID_TOKEN(3)")
		} else {
			return fail("refresh(OLD): code", fmt.Sprintf("got %d (want 3)", e.GetCode()))
		}
	} else {
		return fail("refresh(OLD): expected error", "got session")
	}

	// ── 5. login bad → INVALID_CREDENTIALS(1) ──
	lbEnv := &envv1.Envelope{
		MessageId: "e2e-5", SentAt: timestamppb.New(time.Now()), ProtocolVersion: 1,
		Payload: &envv1.Envelope_LoginRequest{
			LoginRequest: &authv1.LoginRequest{Email: email, Password: "wrong-pass-99"},
		},
	}
	lbResp, err := call(sess, lbEnv)
	if err != nil {
		return err
	}
	lbP, isP5 := lbResp.GetPayload().(*envv1.Envelope_LoginResponse)
	if !isP5 {
		return fail("login(bad): type", fmt.Sprintf("got %T", lbResp.GetPayload()))
	}
	if e := lbP.LoginResponse.GetError(); e != nil {
		if e.GetCode() == authv1.AuthErrorCode_AUTH_ERROR_CODE_INVALID_CREDENTIALS {
			ok("login(bad): INVALID_CREDENTIALS(1)")
		} else {
			return fail("login(bad): code", fmt.Sprintf("got %d (want 1)", e.GetCode()))
		}
	} else {
		return fail("login(bad): expected error", "got session")
	}

	// ── 6. register dup → EMAIL_TAKEN(2) ──
	rgEnv := &envv1.Envelope{
		MessageId: "e2e-6", SentAt: timestamppb.New(time.Now()), ProtocolVersion: 1,
		Payload: &envv1.Envelope_RegisterRequest{
			RegisterRequest: &authv1.RegisterRequest{Email: email, Password: pwd, DisplayName: "dup"},
		},
	}
	rgResp, err := call(sess, rgEnv)
	if err != nil {
		return err
	}
	rgP, isP6 := rgResp.GetPayload().(*envv1.Envelope_RegisterResponse)
	if !isP6 {
		return fail("register(dup): type", fmt.Sprintf("got %T", rgResp.GetPayload()))
	}
	if e := rgP.RegisterResponse.GetError(); e != nil {
		if e.GetCode() == authv1.AuthErrorCode_AUTH_ERROR_CODE_EMAIL_TAKEN {
			ok("register(dup): EMAIL_TAKEN(2)")
		} else {
			return fail("register(dup): code", fmt.Sprintf("got %d (want 2)", e.GetCode()))
		}
	} else {
		return fail("register(dup): expected error", "got session")
	}

	// ── 7. bogus refresh → INVALID_TOKEN(3) ──
	rbRaw, err := refreshRaw(sess, "not.a.real.token")
	if err != nil {
		return err
	}
	if e := rbRaw.RefreshResponse.GetError(); e != nil {
		if e.GetCode() == authv1.AuthErrorCode_AUTH_ERROR_CODE_INVALID_TOKEN {
			ok("refresh(bogus): INVALID_TOKEN(3)")
		} else {
			return fail("refresh(bogus): code", fmt.Sprintf("got %d (want 3)", e.GetCode()))
		}
	} else {
		return fail("refresh(bogus): expected error", "got tokens")
	}

	// ── 8. logout → success ──
	loEnv := &envv1.Envelope{
		MessageId: "e2e-8", SentAt: timestamppb.New(time.Now()), ProtocolVersion: 1,
		Payload: &envv1.Envelope_LogoutRequest{
			LogoutRequest: &authv1.LogoutRequest{RefreshToken: refreshToken},
		},
	}
	loResp, err := call(sess, loEnv)
	if err != nil {
		return err
	}
	loP, isP8 := loResp.GetPayload().(*envv1.Envelope_LogoutResponse)
	if !isP8 {
		return fail("logout: type", fmt.Sprintf("got %T", loResp.GetPayload()))
	}
	if loP.LogoutResponse.GetSuccess() != nil {
		ok("logout: success")
	} else if e := loP.LogoutResponse.GetError(); e != nil {
		return fail("logout: error", fmt.Sprintf("%d %s", e.GetCode(), e.GetMessage()))
	} else {
		return fail("logout: outcome", "nil")
	}

	// ── 9. refresh after revoke → INVALID_TOKEN(3) ──
	rvRaw, err := refreshRaw(sess, refreshToken)
	if err != nil {
		return err
	}
	if e := rvRaw.RefreshResponse.GetError(); e != nil {
		if e.GetCode() == authv1.AuthErrorCode_AUTH_ERROR_CODE_INVALID_TOKEN {
			ok("refresh(revoke): INVALID_TOKEN(3)")
		} else {
			return fail("refresh(revoke): code", fmt.Sprintf("got %d (want 3)", e.GetCode()))
		}
	} else {
		return fail("refresh(revoke): expected error", "got tokens")
	}

	return nil
}

// refreshCall — refresh, returns *TokenPair on success, nil on error outcome.
func refreshCall(sess *wt.Session, token string) (*authv1.TokenPair, error) {
	resp, err := refreshRaw(sess, token)
	if err != nil {
		return nil, err
	}
	return resp.RefreshResponse.GetTokens(), nil
}

// refreshRaw — refresh, returns the Envelope_RefreshResponse wrapper (caller reads oneof).
func refreshRaw(sess *wt.Session, token string) (*envv1.Envelope_RefreshResponse, error) {
	env := &envv1.Envelope{
		MessageId: fmt.Sprintf("e2e-%d", time.Now().UnixNano()),
		SentAt:    timestamppb.New(time.Now()), ProtocolVersion: 1,
		Payload: &envv1.Envelope_RefreshRequest{
			RefreshRequest: &authv1.RefreshRequest{RefreshToken: token},
		},
	}
	resp, err := call(sess, env)
	if err != nil {
		return nil, err
	}
	p, ok := resp.GetPayload().(*envv1.Envelope_RefreshResponse)
	if !ok {
		return nil, fmt.Errorf("refreshRaw: expected RefreshResponse, got %T", resp.GetPayload())
	}
	return p, nil
}

// ── helpers ──

// call — 1 exchange: send envelope → read envelope.
func call(sess *wt.Session, req *envv1.Envelope) (*envv1.Envelope, error) {
	t0 := time.Now()
	str, err := sess.OpenStream()
	if err != nil {
		return nil, fmt.Errorf("open stream: %w", err)
	}
	defer str.Close()

	reqBytes, err := proto.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal: %w", err)
	}
	if _, err := str.Write(frame(reqBytes)); err != nil {
		return nil, fmt.Errorf("write: %w", err)
	}

	respBytes, err := readFrame(str)
	if err != nil {
		return nil, fmt.Errorf("read resp: %w", err)
	}
	var resp envv1.Envelope
	if err := proto.Unmarshal(respBytes, &resp); err != nil {
		return nil, fmt.Errorf("unmarshal resp: %w", err)
	}
	log.Printf("    (rt %dms: req=%dB resp=%dB)", time.Since(t0).Milliseconds(), len(reqBytes), len(respBytes))
	return &resp, nil
}

// loadTLS — импорт dev-CA.
func loadTLS() (*tls.Config, error) {
	caPath := "certs/ca/ca.pem"
	if _, err := os.Stat(caPath); err != nil {
		caPath = "../webtransport-protobuf-certs/ca/ca.pem"
	}
	b, err := os.ReadFile(caPath)
	if err != nil {
		return &tls.Config{InsecureSkipVerify: true}, nil //nolint:gosec
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("CA parse failed")
	}
	return &tls.Config{RootCAs: pool}, nil
}

// ── framing (PROTOCOL.md §2) ──
func frame(p []byte) []byte {
	out := make([]byte, 4+len(p))
	out[0] = byte(len(p) >> 24)
	out[1] = byte(len(p) >> 16)
	out[2] = byte(len(p) >> 8)
	out[3] = byte(len(p))
	copy(out[4:], p)
	return out
}
func readFrame(r io.Reader) ([]byte, error) {
	h := make([]byte, 4)
	if _, err := io.ReadFull(r, h); err != nil {
		return nil, err
	}
	n := uint32(h[0])<<24 | uint32(h[1])<<16 | uint32(h[2])<<8 | uint32(h[3])
	if n > 1024*1024 {
		return nil, fmt.Errorf("frame too large: %d", n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	return b, nil
}
