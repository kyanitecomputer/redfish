package update

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"src.kyanite.computer/redfish/server"
	"src.kyanite.computer/redfish/task"
)

// pushBody builds a multipart push request body from (name, content) pairs.
func pushBody(t *testing.T, parts ...[2]string) (string, *bytes.Buffer) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for _, p := range parts {
		w, err := mw.CreateFormFile(p[0], p[0])
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(p[1]))
	}
	mw.Close()
	return mw.FormDataContentType(), &buf
}

func push(t *testing.T, url, contentType string, body *bytes.Buffer) *http.Response {
	t.Helper()
	resp, err := http.Post(url, contentType, body)
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	resp.Body.Close()
	return resp
}

func TestPushAdvertised(t *testing.T) {
	b := newFakeInstaller()
	mux := http.NewServeMux()
	s := New(b, task.New())
	s.MaxImageSizeBytes = 1 << 20
	s.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	_, m := do(t, "GET", srv.URL+ServiceURI, "")
	if m["MultipartHttpPushUri"] != MultipartPushURI || m["MaxImageSizeBytes"] != float64(1<<20) {
		t.Errorf("UpdateService = %v", m)
	}
}

func TestPush(t *testing.T) {
	b := newFakeInstaller()
	srv := newTestServer(t, b)
	ct, body := pushBody(t,
		[2]string{"UpdateParameters", `{"Targets":["/redfish/v1/UpdateService/FirmwareInventory/bmc"],"ForceUpdate":true}`},
		[2]string{"UpdateFile", "image-bytes"},
	)
	done := make(chan *http.Response)
	go func() { done <- push(t, srv.URL+MultipartPushURI, ct, body) }()

	call := <-b.got
	if call.data != "image-bytes" {
		t.Errorf("image = %q", call.data)
	}
	if len(call.req.Targets) != 1 || !call.req.ForceUpdate || call.req.Stage {
		t.Errorf("request = %+v", call.req)
	}
	resp := <-done
	if resp.StatusCode != http.StatusAccepted || !strings.HasPrefix(resp.Header.Get("Location"), task.MonitorURI+"/") {
		t.Errorf("status %d, Location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	b.release <- nil
}

// earlyInstaller fails without reading the image.
type earlyInstaller struct{ *fakeBackend }

func (earlyInstaller) Install(context.Context, Image, Request, func(int)) error {
	return errors.New("unsupported image")
}

func TestPushInstallReturnsEarly(t *testing.T) {
	srv := newTestServer(t, earlyInstaller{newFake()})
	file := [2]string{"UpdateFile", strings.Repeat("x", 1<<20)}
	ct, body := pushBody(t, file)
	if resp := push(t, srv.URL+MultipartPushURI, ct, body); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("status %d, want 202", resp.StatusCode)
	}
	// UpdateParameters after the image fails the request also when Install
	// did not read the image.
	ct, body = pushBody(t, file, [2]string{"UpdateParameters", `{"Stage":true}`})
	if resp := push(t, srv.URL+MultipartPushURI, ct, body); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("parameters after the image: status %d, want 400", resp.StatusCode)
	}
}

func TestPushRejected(t *testing.T) {
	tests := []struct {
		name       string
		parts      [][2]string
		rawType    string
		wantStatus int
	}{
		{"not multipart", nil, "application/json", http.StatusBadRequest},
		{"no file", [][2]string{{"UpdateParameters", `{}`}}, "", http.StatusBadRequest},
		{"bad parameters", [][2]string{{"UpdateParameters", `{`}, {"UpdateFile", "x"}}, "", http.StatusBadRequest},
		{"too large", [][2]string{{"UpdateFile", strings.Repeat("x", 4096)}}, "", http.StatusRequestEntityTooLarge},
		{"large parameters", [][2]string{{"UpdateParameters", `{"Targets":[]` + strings.Repeat(" ", maxParamsBytes) + `}`}, {"UpdateFile", "x"}}, "", http.StatusRequestEntityTooLarge},
		{"parameters after the file", [][2]string{{"UpdateFile", "x"}, {"UpdateParameters", `{"Stage":true}`}}, "", http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := newFakeInstaller()
			mux := http.NewServeMux()
			s := New(b, task.New())
			s.MaxImageSizeBytes = 1024
			if tt.name == "large parameters" {
				s.MaxImageSizeBytes = 0
			}
			s.Register(mux)
			srv := httptest.NewServer(mux)
			defer srv.Close()

			ct, body := pushBody(t, tt.parts...)
			if tt.rawType != "" {
				ct, body = tt.rawType, bytes.NewBufferString(`{}`)
			}
			if resp := push(t, srv.URL+MultipartPushURI, ct, body); resp.StatusCode != tt.wantStatus {
				t.Errorf("status %d, want %d", resp.StatusCode, tt.wantStatus)
			}
		})
	}
}

// TestPushStalled stalls in the middle of the image behind
// server.BodyIdleTimeout: the client gets 408.
func TestPushStalled(t *testing.T) {
	mux := http.NewServeMux()
	New(newFakeInstaller(), task.New()).Register(mux)
	srv := httptest.NewServer(server.BodyIdleTimeout(mux, 100*time.Millisecond))
	t.Cleanup(srv.Close)
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	part := "--b\r\nContent-Disposition: form-data; name=\"UpdateFile\"; filename=\"i\"\r\n\r\npart of an image"
	fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: x\r\nContent-Type: multipart/form-data; boundary=b\r\n"+
		"Content-Length: 100000\r\n\r\n%s", MultipartPushURI, part)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(conn).ReadString('\n')
	if !strings.HasPrefix(line, "HTTP/1.1 408") {
		t.Errorf("response = %q, %v; want 408", line, err)
	}
}

// fickleInstaller stops being able to install after the service registered
// its routes.
type fickleInstaller struct {
	*fakeInstaller
	installs atomic.Bool
}

func (f *fickleInstaller) Installs() bool { return f.installs.Load() }

func TestInstallerGoneAfterRegister(t *testing.T) {
	b := &fickleInstaller{fakeInstaller: newFakeInstaller()}
	b.installs.Store(true)
	srv := newTestServer(t, b)
	b.installs.Store(false)
	if code, _ := do(t, "POST", srv.URL+SimpleUpdateURI, `{"ImageURI":"http://x/i"}`); code != http.StatusBadRequest {
		t.Errorf("SimpleUpdate: status %d, want 400", code)
	}
	ct, body := pushBody(t, [2]string{"UpdateFile", "image"})
	if resp := push(t, srv.URL+MultipartPushURI, ct, body); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("push: status %d, want 400", resp.StatusCode)
	}
}

type requestKey struct{}

// contextInstaller tells the context and the request of an update.
type contextInstaller struct {
	*fakeBackend
	got chan string
}

func (c contextInstaller) Install(ctx context.Context, img Image, req Request, _ func(int)) error {
	_, err := io.Copy(io.Discard, img.Body)
	user, _ := ctx.Value(requestKey{}).(string)
	_, cached := ctx.Value(inventoriesKey{}).(*inventories)
	c.got <- fmt.Sprintf("%s %q cached=%t %v", user, req.ApplyTime, cached, ctx.Err())
	return err
}

func TestPushApplyTime(t *testing.T) {
	for _, tt := range []struct {
		params string
		status int
		want   string
	}{
		{`{}`, http.StatusAccepted, `admin "" cached=false <nil>`},
		{`{"@Redfish.OperationApplyTime":"Immediate"}`, http.StatusAccepted, `admin "Immediate" cached=false <nil>`},
		{`{"@Redfish.OperationApplyTime":"OnReset"}`, http.StatusAccepted, `admin "OnReset" cached=false <nil>`},
		{`{"@Redfish.OperationApplyTime":"AtMaintenanceWindowStart"}`, http.StatusBadRequest, ""},
		{`{"@Redfish.OperationApplyTime":1}`, http.StatusBadRequest, ""},
	} {
		// A service of its own, as the last update may not have ended.
		got := make(chan string, 1)
		mux := http.NewServeMux()
		New(contextInstaller{newFake(), got}, task.New()).Register(mux)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx, cancel := context.WithCancel(context.WithValue(r.Context(), requestKey{}, "admin"))
			defer cancel()
			mux.ServeHTTP(w, r.WithContext(withInventories(ctx)))
		}))
		t.Cleanup(srv.Close)
		ct, body := pushBody(t, [2]string{"UpdateParameters", tt.params}, [2]string{"UpdateFile", "x"})
		resp := push(t, srv.URL+MultipartPushURI, ct, body)
		if resp.StatusCode != tt.status {
			t.Errorf("%s: status %d, want %d", tt.params, resp.StatusCode, tt.status)
			continue
		}
		if tt.want != "" {
			if g := <-got; g != tt.want {
				t.Errorf("%s: %s, want %s", tt.params, g, tt.want)
			}
		}
	}
}
