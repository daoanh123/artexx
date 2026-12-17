package cloudaudit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Storage hosts the probe may contact. Anything else is refused so the
// endpoint cannot be used to reach internal services.
var storageHostSuffixes = []string{
	".amazonaws.com", ".amazonaws.com.cn",
	".aliyuncs.com",
	".myqcloud.com",
	".myhuaweicloud.com",
	"storage.googleapis.com",
	".blob.core.windows.net",
}

var bucketNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]$`)

// StorageTarget is a parsed probe target.
type StorageTarget struct {
	Input    string `json:"input"`
	Provider string `json:"provider"`
	URL      string `json:"url"`
}

// ParseStorageTarget accepts a full bucket URL on a known storage host, or a
// shorthand: s3://bucket, oss://bucket@region, cos://bucket-appid@region,
// obs://bucket@region, gs://bucket, azure://account/container.
func ParseStorageTarget(in string) (StorageTarget, error) {
	s := strings.TrimSpace(in)
	t := StorageTarget{Input: s}
	scheme, rest, ok := strings.Cut(s, "://")
	if !ok {
		return t, errors.New("expected a URL or provider://bucket")
	}
	bucket, region, _ := strings.Cut(rest, "@")
	bucket = strings.Trim(bucket, "/")
	switch strings.ToLower(scheme) {
	case "http", "https":
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" {
			return t, errors.New("invalid URL")
		}
		if !allowedStorageHost(u.Hostname()) {
			return t, fmt.Errorf("host %s is not a known cloud storage endpoint", u.Hostname())
		}
		u.Scheme = "https"
		u.User = nil
		t.URL = u.String()
		t.Provider = providerForHost(u.Hostname())
		return t, nil
	case "s3":
		if region == "" {
			t.URL = "https://" + bucket + ".s3.amazonaws.com/"
		} else {
			t.URL = "https://" + bucket + ".s3." + region + ".amazonaws.com/"
		}
		t.Provider = "aws"
	case "oss":
		if region == "" {
			region = "oss-cn-hangzhou"
		}
		if !strings.HasPrefix(region, "oss-") {
			region = "oss-" + region
		}
		t.URL = "https://" + bucket + "." + region + ".aliyuncs.com/"
		t.Provider = "aliyun"
	case "cos":
		if region == "" {
			region = "ap-guangzhou"
		}
		t.URL = "https://" + bucket + ".cos." + region + ".myqcloud.com/"
		t.Provider = "tencent"
	case "obs":
		if region == "" {
			region = "cn-north-4"
		}
		t.URL = "https://" + bucket + ".obs." + region + ".myhuaweicloud.com/"
		t.Provider = "huawei"
	case "gs", "gcs":
		t.URL = "https://storage.googleapis.com/storage/v1/b/" + bucket + "/o?maxResults=20"
		t.Provider = "gcp"
	case "azure":
		acct, cont, ok := strings.Cut(bucket, "/")
		if !ok || acct == "" || cont == "" {
			return t, errors.New("azure target must be azure://account/container")
		}
		t.URL = "https://" + acct + ".blob.core.windows.net/" + cont + "?restype=container&comp=list&maxresults=20"
		t.Provider = "azure"
		return t, validLabel(acct)
	default:
		return t, fmt.Errorf("unknown scheme %q", scheme)
	}
	if !bucketNameRe.MatchString(strings.ToLower(bucket)) {
		return t, fmt.Errorf("invalid bucket name %q", bucket)
	}
	if region != "" {
		if err := validLabel(region); err != nil {
			return t, err
		}
	}
	return t, nil
}

func validLabel(s string) error {
	if !regexp.MustCompile(`^[a-z0-9][a-z0-9\-]{0,62}$`).MatchString(s) {
		return fmt.Errorf("invalid name %q", s)
	}
	return nil
}

func allowedStorageHost(h string) bool {
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if net.ParseIP(h) != nil {
		return false
	}
	for _, suf := range storageHostSuffixes {
		if h == strings.TrimPrefix(suf, ".") || strings.HasSuffix(h, suf) {
			return true
		}
	}
	return false
}

func providerForHost(h string) string {
	switch {
	case strings.Contains(h, "amazonaws"):
		return "aws"
	case strings.Contains(h, "aliyuncs"):
		return "aliyun"
	case strings.Contains(h, "myqcloud"):
		return "tencent"
	case strings.Contains(h, "myhuaweicloud"):
		return "huawei"
	case strings.Contains(h, "googleapis"):
		return "gcp"
	case strings.Contains(h, "windows.net"):
		return "azure"
	}
	return ""
}

// ProbeStorage sends one anonymous GET per target and classifies the answer:
// listable (anyone can enumerate objects), exists-private, not-found or
// unknown. It never writes, and never follows redirects off the storage host.
func ProbeStorage(ctx context.Context, client *http.Client, targets []string) *Result {
	if client == nil {
		client = &http.Client{Timeout: 12 * time.Second}
	}
	c := *client
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 || !allowedStorageHost(req.URL.Hostname()) {
			return http.ErrUseLastResponse
		}
		return nil
	}
	res := &Result{Kind: KindStorage}
	if len(targets) > 50 {
		targets = targets[:50]
		res.Warnings = append(res.Warnings, "only the first 50 targets were probed")
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for _, raw := range targets {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		t, err := ParseStorageTarget(raw)
		if err != nil {
			mu.Lock()
			res.Warnings = append(res.Warnings, fmt.Sprintf("%s: %v", strings.TrimSpace(raw), err))
			mu.Unlock()
			continue
		}
		wg.Add(1)
		go func(t StorageTarget) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			f := probeOne(ctx, &c, t)
			mu.Lock()
			res.Findings = append(res.Findings, f)
			mu.Unlock()
		}(t)
	}
	wg.Wait()
	res.finish()
	return res
}

var (
	reListMarkers = regexp.MustCompile(`<ListBucketResult|<EnumerationResults|"kind"\s*:\s*"storage#objects"`)
	reKeys        = regexp.MustCompile(`<Key>([^<]{1,200})</Key>|<Name>([^<]{1,200})</Name>|"name"\s*:\s*"([^"]{1,200})"`)
)

func probeOne(ctx context.Context, c *http.Client, t StorageTarget) Finding {
	f := Finding{Resource: t.Input, Evidence: map[string]any{"provider": t.Provider, "url": t.URL}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.URL, nil)
	if err != nil {
		f.RuleID, f.Severity, f.Title, f.Detail = "storage:error", SevInfo, "Probe failed", err.Error()
		return f
	}
	req.Header.Set("User-Agent", "artexx-cloudaudit/1")
	resp, err := c.Do(req)
	if err != nil {
		f.RuleID, f.Severity, f.Title, f.Detail = "storage:error", SevInfo, "Probe failed", err.Error()
		return f
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	f.Evidence["status"] = resp.StatusCode
	text := string(body)
	switch {
	case resp.StatusCode == 200 && reListMarkers.MatchString(text):
		var keys []string
		for _, m := range reKeys.FindAllStringSubmatch(text, 8) {
			for _, g := range m[1:] {
				if g != "" {
					keys = append(keys, g)
				}
			}
		}
		f.RuleID, f.Severity, f.Title = "storage:public-list", SevHigh, "Bucket is publicly listable (anonymous ListObjects)"
		f.Evidence["sample_keys"] = keys
	case resp.StatusCode == 200:
		f.RuleID, f.Severity, f.Title = "storage:public-read", SevMedium, "Endpoint answers anonymously with 200 (review the content)"
	case resp.StatusCode == 403 || resp.StatusCode == 401:
		f.RuleID, f.Severity, f.Title = "storage:private", SevInfo, "Bucket exists but denies anonymous listing"
	case resp.StatusCode == 404 || strings.Contains(text, "NoSuchBucket") || strings.Contains(text, "ContainerNotFound"):
		f.RuleID, f.Severity, f.Title = "storage:not-found", SevInfo, "Bucket does not exist (check for takeover if it is still referenced)"
	default:
		f.RuleID, f.Severity, f.Title = "storage:unknown", SevInfo, fmt.Sprintf("Unexpected HTTP %d", resp.StatusCode)
	}
	return f
}
