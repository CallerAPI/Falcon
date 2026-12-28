package export

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
)

type oneRequest struct{ *http.Request }

func (o *oneRequest) RoundTrip(r *http.Request) (*http.Response, error) {
	o.Request = r
	return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: r}, nil
}

// A server that checks the signature refuses a file when the signed path is not
// escaped the way AWS does it. The signatures here come from the AWS SDK for Go
// (aws-sdk-go-v2 v1.51.2, aws/signer/v4) and not from our code. The same
// program gives the signature that AWS publishes for a PUT of test$file.text:
// https://docs.aws.amazon.com/AmazonS3/latest/developerguide/sig-v4-header-based-auth.html
func TestS3PathIsSignedLikeAWS(t *testing.T) {
	const key = "dt=2000-01-01/hour=00/x.jsonl"
	// The clock in the bubble stands at midnight UTC on 2000-01-01.
	synctest.Test(t, func(t *testing.T) {
		for prefix, want := range map[string]string{
			"falcon/i":                            "d8e17a76f4f3bee161c9195b6c75f9a2645e34ff13d24588d7846574e82184dc",
			" !\"#$%&'()*+,-.:;<=>?@[\\]^_`{|}~é": "a5922faaefc35a47b645d284684a9d72366367b5250868ab6ec475ca90a35417",
		} {
			var sent oneRequest
			s := &S3{Endpoint: "https://s3.example", Bucket: "b", AccessKey: "a", SecretKey: "s", Prefix: prefix, HTTP: &http.Client{Transport: &sent}}
			if err := s.Put(context.Background(), key, []byte("{}\n"), "application/x-ndjson"); err != nil {
				t.Errorf("prefix %q: %v", prefix, err)
				continue
			}
			if _, got, _ := strings.Cut(sent.Header.Get("Authorization"), "Signature="); got != want {
				t.Errorf("prefix %q: signature %s, the AWS SDK gives %s", prefix, got, want)
			}
			line := sent.URL.RequestURI()
			if u, err := url.ParseRequestURI(line); err != nil || u.Path != "/b/"+prefix+"/"+key || u.RawQuery != "" {
				t.Errorf("prefix %q: the request names another file: %s", prefix, line)
			}
		}
	})
}
