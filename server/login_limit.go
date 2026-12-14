package server

import (
	"net"
	"net/http"
	"sync"
	"time"
)

// Failed password checks are limited per client IP so the fixed admin account
// cannot be brute-forced. The limiter is in memory: a restart clears it.
const (
	loginMaxFailures = 5
	loginWindow      = 15 * time.Minute
	loginLockout     = 15 * time.Minute
	loginMaxTracked  = 10000
)

const errTooManyLogins = "Too many failed sign-in attempts; try again later"

type loginAttempts struct {
	failures    int
	first       time.Time
	lockedUntil time.Time
}

type loginLimiter struct {
	mu  sync.Mutex
	now func() time.Time
	ips map[string]*loginAttempts
}

// logins is shared by every Server in the process; there is one admin account.
var logins = newLoginLimiter()

func newLoginLimiter() *loginLimiter {
	return &loginLimiter{now: time.Now, ips: map[string]*loginAttempts{}}
}

// clientIP uses the TCP peer address only; X-Forwarded-For is client-controlled
// and would let an attacker pick a fresh bucket for every guess.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// Locked reports whether ip must wait before another password check.
func (l *loginLimiter) Locked(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	a := l.ips[ip]
	return a != nil && l.now().Before(a.lockedUntil)
}

// Fail records a wrong password from ip.
func (l *loginLimiter) Fail(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	a := l.ips[ip]
	if a == nil || now.Sub(a.first) > loginWindow {
		if a == nil && len(l.ips) >= loginMaxTracked {
			l.pruneLocked(now)
		}
		a = &loginAttempts{first: now}
		l.ips[ip] = a
	}
	a.failures++
	if a.failures >= loginMaxFailures {
		a.lockedUntil = now.Add(loginLockout)
		a.failures = 0
		a.first = now
	}
}

// Succeed clears ip's failures after a correct password.
func (l *loginLimiter) Succeed(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.ips, ip)
}

func (l *loginLimiter) pruneLocked(now time.Time) {
	for ip, a := range l.ips {
		if now.Sub(a.first) > loginWindow && !now.Before(a.lockedUntil) {
			delete(l.ips, ip)
		}
	}
}
