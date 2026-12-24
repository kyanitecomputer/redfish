package server

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"src.kyanite.computer/redfish/odata"
)

func TestCheckPatch(t *testing.T) {
	const (
		unknown  = odata.MsgPropertyUnknown
		readOnly = odata.MsgPropertyNotWritable
		null     = odata.MsgPropertyValueTypeError
	)
	writable, others := []string{"AssetTag", "HostName"}, []string{"SerialNumber", "Links"}
	for _, tt := range []struct {
		name, body string
		ignored    []string
		refused    []string
	}{
		{"empty", `{}`, nil, nil},
		{"writable", `{"AssetTag":"b"}`, nil, nil},
		{"writable null only", `{"AssetTag":null}`, nil, []string{null}},
		{"writable null and unknown", `{"AssetTag":null,"Foo":1}`, nil, []string{null, unknown}},
		{"writable null and a change", `{"AssetTag":null,"HostName":"h"}`, []string{null}, nil},
		{"annotations only", `{"@odata.id":"/x","AssetTag@odata.type":"t"}`, nil, nil},
		{"unknown only", `{"Foo":{"AssetTag":1}}`, nil, []string{unknown}},
		{"name inside another property", `{"Deep":1}`, nil, []string{unknown}},
		{"read-only", `{"SerialNumber":"2"}`, nil, []string{readOnly}},
		{"both, with an annotation", `{"@odata.etag":"e","SerialNumber":"2","Foo":1}`, nil, []string{readOnly, unknown}},
		{"mixed", `{"Foo":[1],"AssetTag":"b","SerialNumber":null}`, []string{unknown, readOnly}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ignored, err := CheckPatch([]byte(tt.body), writable, others)
			var refused []odata.ExtendedInfo
			if e, ok := errors.AsType[*Error](err); ok {
				refused = e.Info
				rec := httptest.NewRecorder()
				WriteErr(rec, err)
				if got := strings.Count(rec.Body.String(), `"MessageId"`); rec.Code != http.StatusBadRequest || got != len(tt.refused) {
					t.Errorf("response %d with %d messages: %s", rec.Code, got, rec.Body)
				}
			}
			for _, c := range []struct {
				what string
				got  []odata.ExtendedInfo
				want []string
			}{{"ignored", ignored, tt.ignored}, {"refused", refused, tt.refused}} {
				if len(c.got) != len(c.want) {
					t.Fatalf("%s: %v, want %v", c.what, c.got, c.want)
				}
				for i, m := range c.got {
					if m.MessageID != c.want[i] || m.Severity == "" {
						t.Errorf("%s %d: %+v, want %s", c.what, i, m, c.want[i])
					}
				}
			}
		})
	}
	if _, err := CheckPatch([]byte(`{"AssetTag"`), writable, others); err == nil {
		t.Error("a broken body was accepted")
	}
}

func TestCheckPatchLimits(t *testing.T) {
	object := func(n int) []byte {
		var b strings.Builder
		b.WriteString(`{"AssetTag":"b"`)
		for i := range n {
			fmt.Fprintf(&b, `,"%x":0`, i)
		}
		b.WriteString("}")
		return []byte(b.String())
	}
	for _, tt := range []struct {
		names, messages int
		last            string
	}{
		{maxPatchMessages, maxPatchMessages, "The property 1f is not"},
		{maxPatchMessages + 1, maxPatchMessages + 1, "not listed: 1."},
		{1 << 20 / 9, maxPatchMessages + 1, "not listed: 116476."},
	} {
		ignored, err := CheckPatch(object(tt.names), []string{"AssetTag"}, nil)
		if err != nil || len(ignored) != tt.messages || !strings.Contains(ignored[len(ignored)-1].Message, tt.last) {
			t.Errorf("%d names: %d messages, error %v, last %+v, want %d and %q", tt.names, len(ignored), err, ignored[len(ignored)-1], tt.messages, tt.last)
		}
		rec := httptest.NewRecorder()
		WritePatched(rec, raw(`{}`), ignored)
		if rec.Body.Len() > 16<<10 {
			t.Errorf("%d names: response of %d bytes", tt.names, rec.Body.Len())
		}
	}

	for _, tt := range []struct{ name, want string }{
		{strings.Repeat("a", maxPatchName), strings.Repeat("a", maxPatchName) + " is"},
		{strings.Repeat("a", 60<<10), strings.Repeat("a", maxPatchName) + "... is"},
		{"a" + strings.Repeat("é", 100), "a" + strings.Repeat("é", (maxPatchName-1)/2) + "... is"},
	} {
		_, err := CheckPatch([]byte(`{"`+tt.name+`":0}`), nil, nil)
		if err == nil || !strings.Contains(err.Error(), "The property "+tt.want) {
			t.Errorf("name of %d bytes: %.200v, want %s", len(tt.name), err, tt.want)
		}
	}
}

func TestWritePatchErr(t *testing.T) {
	ignored := []odata.ExtendedInfo{{MessageID: odata.MsgPropertyUnknown, Message: "about Foo", Severity: "Warning"}}
	refused := NotWritable("AssetTag")
	for _, tt := range []struct {
		name    string
		err     error
		ignored []odata.ExtendedInfo
		status  int
		want    int
	}{
		{"400", refused, ignored, http.StatusBadRequest, 2},
		{"400 again", refused, ignored, http.StatusBadRequest, 2},
		{"wrapped 400", fmt.Errorf("provider: %w", refused), ignored, http.StatusBadRequest, 2},
		{"400 with several messages", &Error{Status: http.StatusBadRequest, Info: slices.Repeat(ignored, 3)}, ignored, http.StatusBadRequest, 4},
		{"400, nothing ignored", refused, nil, http.StatusBadRequest, 1},
		{"403", &Error{Status: http.StatusForbidden, MessageID: odata.MsgInsufficientPrivilege}, ignored, http.StatusForbidden, 1},
		{"other", errors.New("disk"), ignored, http.StatusInternalServerError, 1},
	} {
		rec := httptest.NewRecorder()
		WritePatchErr(rec, tt.err, tt.ignored)
		if got := strings.Count(rec.Body.String(), `"MessageId"`); rec.Code != tt.status || got != tt.want {
			t.Errorf("%s: status %d with %d messages, want %d with %d: %s", tt.name, rec.Code, got, tt.status, tt.want, rec.Body)
		}
	}
	if refused.Info != nil {
		t.Error("the error of the provider was changed")
	}
}

type raw string

func (r raw) Bytes() []byte { return []byte(r) }
