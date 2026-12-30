package check

import (
	"bufio"
	"context"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// A mailbox takes the letters of AuthZero, so that a person can read their code.
type mailbox struct{ codes chan [2]string }

var code = regexp.MustCompile(`code is (\d+)`)

func newMailbox(ctx context.Context) (*mailbox, error) {
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:2525")
	if err != nil {
		return nil, err
	}
	b := &mailbox{codes: make(chan [2]string, 16)}
	go func() { <-ctx.Done(); _ = l.Close() }()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go b.take(c)
		}
	}()
	return b, nil
}

func (b *mailbox) take(c net.Conn) {
	defer c.Close()
	say := func(line string) { fmt.Fprintf(c, "%s\r\n", line) }
	say("220 check")
	var to string
	lines := bufio.NewScanner(c)
	lines.Buffer(nil, 1<<20)
	for lines.Scan() {
		switch line := strings.ToUpper(lines.Text()); {
		case strings.HasPrefix(line, "RCPT TO:"):
			to = strings.ToLower(strings.Trim(strings.Fields(line[len("RCPT TO:"):])[0], "<>"))
			say("250 ok")
		case line == "DATA":
			say("354 go on")
			found := ""
			for lines.Scan() && lines.Text() != "." {
				if m := code.FindStringSubmatch(lines.Text()); m != nil && found == "" {
					found = m[1]
				}
			}
			b.codes <- [2]string{to, found}
			say("250 ok")
		case line == "QUIT":
			say("221 bye")
			return
		default:
			say("250 ok")
		}
	}
}

func (b *mailbox) code(ctx context.Context, address string) (string, error) {
	for {
		select {
		case got := <-b.codes:
			if got[0] == address && got[1] != "" {
				return got[1], nil
			}
		case <-ctx.Done():
			return "", fmt.Errorf("no code came for %s: %w", address, ctx.Err())
		}
	}
}

// A person goes through the sign-in pages like a browser would.
type person struct {
	email string
	mail  *mailbox
	web   *http.Client
}

type page struct {
	at     *url.URL
	status int
	body   string
}

func newPerson(email string, mail *mailbox) *person {
	jar, _ := cookiejar.New(nil)
	return &person{email, mail, &http.Client{Jar: jar, Timeout: 30 * time.Second, CheckRedirect: func(r *http.Request, _ []*http.Request) error {
		if r.URL.Port() == "9999" {
			return http.ErrUseLastResponse
		}
		return nil
	}}}
}

func (p *person) send(ctx context.Context, method string, to *url.URL, form url.Values) (page, error) {
	r, err := http.NewRequestWithContext(ctx, method, to.String(), strings.NewReader(form.Encode()))
	if err != nil {
		return page{}, err
	}
	r.Header.Set("Accept", "text/html")
	if method == http.MethodPost {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", to.Scheme+"://"+to.Host)
	}
	res, err := p.web.Do(r)
	if err != nil {
		return page{}, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	at := res.Request.URL
	if to, err := res.Location(); err == nil {
		at = to
	}
	return page{at, res.StatusCode, string(body)}, err
}

var (
	onward = regexp.MustCompile(`<meta http-equiv="refresh" content="0;url=([^"]*)">`)
	hidden = regexp.MustCompile(`<input type="hidden" name="([^"]*)" value="([^"]*)">`)
	scopes = regexp.MustCompile(`name="scope" value="([^"]*)" checked`)
)

// visit opens an address and answers every page of AuthZero until it leads somewhere else.
func (p *person) visit(ctx context.Context, address string) (page, error) {
	to, err := url.Parse(address)
	if err != nil {
		return page{}, err
	}
	got, err := p.send(ctx, http.MethodGet, to, nil)
	for range 10 {
		if err != nil {
			return got, err
		}
		if m := onward.FindStringSubmatch(got.body); m != nil {
			next, err := got.at.Parse(html.UnescapeString(m[1]))
			if err != nil {
				return got, err
			}
			if next.Port() == "9999" {
				return page{at: next}, nil
			}
			if got, err = p.send(ctx, http.MethodGet, next, nil); err != nil {
				return got, err
			}
			continue
		}
		action, form, err := p.answer(ctx, got)
		if err != nil || action == "" {
			return got, err
		}
		if got, err = p.send(ctx, http.MethodPost, got.at.ResolveReference(&url.URL{Path: action}), form); err != nil {
			return got, err
		}
	}
	return got, fmt.Errorf("still at %s after 10 pages", got.at.Path)
}

func (p *person) answer(ctx context.Context, at page) (string, url.Values, error) {
	if !strings.HasSuffix(at.at.Host, ".authzero.localhost") {
		return "", nil, nil
	}
	has := func(action string) bool { return strings.Contains(at.body, `<form method="post" action="`+action+`"`) }
	switch {
	case has("/signin/code"):
		code, err := p.mail.code(ctx, p.email)
		return "/signin/code", url.Values{"code": {code}}, err
	case has("/signin/email"):
		return "/signin/email", url.Values{"email": {p.email}}, nil
	case has("/consent"):
		form := url.Values{"decision": {"approve"}}
		for _, m := range hidden.FindAllStringSubmatch(at.body, -1) {
			form.Set(html.UnescapeString(m[1]), html.UnescapeString(m[2]))
		}
		for _, m := range scopes.FindAllStringSubmatch(at.body, -1) {
			form.Add("scope", html.UnescapeString(m[1]))
		}
		return "/consent", form, nil
	}
	return "", nil, nil
}
