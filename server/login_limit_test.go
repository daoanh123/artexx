package server

import (
	"testing"
	"time"
)

func TestLoginLimiterLocksAfterRepeatedFailures(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	l := newLoginLimiter()
	l.now = func() time.Time { return now }
	for i := 0; i < loginMaxFailures-1; i++ {
		l.Fail("1.2.3.4")
	}
	if l.Locked("1.2.3.4") {
		t.Fatal("locked before the limit")
	}
	l.Fail("1.2.3.4")
	if !l.Locked("1.2.3.4") {
		t.Fatal("not locked at the limit")
	}
	if l.Locked("5.6.7.8") {
		t.Fatal("another IP was locked")
	}
	now = now.Add(loginLockout + time.Second)
	if l.Locked("1.2.3.4") {
		t.Fatal("still locked after the lockout")
	}
}

func TestLoginLimiterSuccessClears(t *testing.T) {
	l := newLoginLimiter()
	for i := 0; i < loginMaxFailures-1; i++ {
		l.Fail("ip")
	}
	l.Succeed("ip")
	l.Fail("ip")
	if l.Locked("ip") {
		t.Fatal("success did not reset failures")
	}
}
