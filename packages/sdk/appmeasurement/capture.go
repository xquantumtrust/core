// Package appmeasurement records the TLS connection a Go application actually used.
package appmeasurement

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	discovery "github.com/xquantumtrust/core/packages/crypto-discovery"
	policy "github.com/xquantumtrust/core/packages/policy-engine"
	"github.com/xquantumtrust/core/packages/protocol"
)

type Record struct {
	Application   string          `json:"application"`
	Operation     string          `json:"operation"`
	Authority     string          `json:"api"`
	RouteHash     string          `json:"routeHash"`
	HTTPStatus    int             `json:"httpStatus"`
	NewConnection bool            `json:"newConnection"`
	Resumed       bool            `json:"tlsResumed"`
	TLS           protocol.Report `json:"tls"`
}

var safeID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,79}$`)

type attemptKey struct{}

// Attempt ties the application response to the socket assigned to this request.
type Attempt struct {
	Request    *http.Request
	connection atomic.Uint32
}

// Start adds observation callbacks without altering TLS verification or routing.
func Start(request *http.Request) *Attempt {
	attempt := &Attempt{}
	if request == nil {
		return attempt
	}
	ctx := context.WithValue(request.Context(), attemptKey{}, attempt)
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		if info.Reused {
			attempt.connection.Store(2)
		} else {
			attempt.connection.Store(1)
		}
	}}
	attempt.Request = request.WithContext(httptrace.WithClientTrace(ctx, trace))
	return attempt
}

func fingerprint(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func authority(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

// Capture uses the response of the original application request. It makes no
// network calls and does not read the request or response body.
func (a *Attempt) Capture(application, operation string, response *http.Response) (Record, error) {
	if !safeID.MatchString(application) || !safeID.MatchString(operation) {
		return Record{}, errors.New("application and operation require short stable identifiers")
	}
	if a == nil {
		return Record{}, errors.New("missing traced request")
	}
	request := a.Request
	if request == nil || request.URL == nil || request.URL.Scheme != "https" || request.URL.Hostname() == "" ||
		response == nil || response.Request == nil || response.Request.URL == nil || response.TLS == nil {
		return Record{}, errors.New("expected the application request and its HTTPS response")
	}
	final := response.Request
	if final.Context().Value(attemptKey{}) != a || a.connection.Load() == 0 {
		return Record{}, errors.New("response is not associated with the traced request")
	}
	if final.Response != nil || request.Method != final.Method || request.URL.String() != final.URL.String() {
		return Record{}, errors.New("the application request was redirected")
	}
	state := response.TLS
	host := strings.ToLower(request.URL.Hostname())
	if !state.HandshakeComplete || len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return Record{}, errors.New("no verified TLS chain on the application connection")
	}
	leaf := state.PeerCertificates[0]
	if !leaf.Equal(state.VerifiedChains[0][0]) || leaf.VerifyHostname(host) != nil {
		return Record{}, errors.New("certificate identity does not match the API")
	}
	report := protocol.NewReport(host, time.Now().UTC())
	report.Status = "ok"
	report.Protocol = tls.VersionName(state.Version)
	if state.CurveID != 0 {
		report.KeyExchange = state.CurveID.String()
	}
	report.Chain = discovery.CertificateChain(state.PeerCertificates)
	policy.Evaluate(&report)
	method := request.Method
	if method == "" {
		method = http.MethodGet
	}
	path := request.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	return Record{Application: application, Operation: operation, Authority: authority(request.URL),
		RouteHash: fingerprint([]byte(method + " " + path)), HTTPStatus: response.StatusCode,
		NewConnection: a.connection.Load() == 1, Resumed: state.DidResume, TLS: report}, nil
}
