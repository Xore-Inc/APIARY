package main

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

/* ---------------- POP3 and IMAP (ports 110 and 143) ----------------
   The login stage of Dovecot. Every login is recorded and refused after the
   time PAM takes. */

const (
	mailIdle     = 3 * time.Minute
	mailBadLimit = 3
)

func (s *sensors) handlePOP3(c net.Conn, log *sessionLogger, port int) {
	ip := srcIP(c)
	r := bufio.NewReader(c)
	id := s.id.Mail
	say := func(f string, a ...any) { fmt.Fprintf(c, f+"\r\n", a...) }
	say("%s", id.POP3Greeting)
	login := func(user, pass string) {
		log.emit(event{Proto: "pop3", Port: port, SrcIP: ip, Event: "login", Username: user, Password: pass})
		setDeadline(c, mailIdle)
		log.turn.sleep(loginDelay())
		say("-ERR [AUTH] Authentication failed.")
	}
	user, haveUser, bad := "", false, 0
	for range 500 {
		setDeadline(c, mailIdle)
		line, ok := readLine(r)
		if !ok {
			if line != "" {
				log.emit(event{Proto: "pop3", Port: port, SrcIP: ip, Event: "command", Command: line})
			}
			return
		}
		cmd, arg, _ := strings.Cut(line, " ")
		up := strings.ToUpper(cmd)
		if up != "USER" && up != "PASS" && up != "QUIT" && line != "" {
			log.emit(event{Proto: "pop3", Port: port, SrcIP: ip, Event: "command", Command: line})
		}
		switch up {
		case "CAPA":
			say("+OK\r\n%s\r\n.", strings.Join(id.POP3Capa, "\r\n"))
		case "USER":
			user, haveUser = arg, true
			say("+OK")
		case "PASS":
			if !haveUser {
				say("-ERR No username given.")
				continue
			}
			login(user, arg)
			user, haveUser = "", false
		case "AUTH":
			mech, initial, hasInitial := strings.Cut(arg, " ")
			switch {
			case arg == "":
				say("+OK\r\nPLAIN\r\n.")
			case !strings.EqualFold(mech, "PLAIN"):
				say("-ERR [AUTH] Unsupported authentication mechanism.")
			default:
				if !hasInitial {
					say("+ ")
					if initial, ok = readLine(r); !ok {
						return
					}
				}
				switch u, p, err := saslPlain(initial); {
				case initial == "*":
					say("-ERR Authentication aborted by client.")
				case err != nil && hasInitial:
					say("-ERR [AUTH] Invalid base64 data in initial response")
				case err != nil:
					say("-ERR [AUTH] Invalid base64 in response")
				default:
					login(u, p)
				}
			}
		case "STLS":
			say("-ERR TLS support isn't enabled.")
		case "QUIT":
			say("+OK Logging out")
			return
		default:
			say("-ERR Unknown command.")
			if bad++; bad >= mailBadLimit {
				say("-ERR Too many invalid bad commands.")
				return
			}
		}
	}
}

func saslPlain(s string) (user, pass string, err error) {
	dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return "", "", err
	}
	p := strings.SplitN(string(dec), "\x00", 3)
	if len(p) < 3 {
		return string(dec), "", nil
	}
	return p[1], p[2], nil
}

var (
	errIMAPQuote = errors.New("quote")
	errIMAPSize  = errors.New("size")
)

const imapMaxLiteral = 8192

func (s *sensors) handleIMAP(c net.Conn, log *sessionLogger, port int) {
	ip := srcIP(c)
	r := bufio.NewReader(c)
	id := s.id.Mail
	say := func(f string, a ...any) { fmt.Fprintf(c, f+"\r\n", a...) }
	say("%s", id.IMAPGreeting)
	login := func(tag, user, pass string) {
		log.emit(event{Proto: "imap", Port: port, SrcIP: ip, Event: "login", Username: user, Password: pass})
		setDeadline(c, mailIdle)
		log.turn.sleep(loginDelay())
		say("%s NO [AUTHENTICATIONFAILED] Authentication failed.", tag)
	}
	bad := 0
	for range 500 {
		setDeadline(c, mailIdle)
		line, ok := readLine(r)
		if !ok {
			if line != "" {
				log.emit(event{Proto: "imap", Port: port, SrcIP: ip, Event: "command", Command: line})
			}
			return
		}
		tag, rest, _ := strings.Cut(line, " ")
		cmd, arg, _ := strings.Cut(rest, " ")
		up := strings.ToUpper(cmd)
		if up != "LOGIN" && up != "LOGOUT" && line != "" {
			log.emit(event{Proto: "imap", Port: port, SrcIP: ip, Event: "command", Command: line})
		}
		wrong := false
		switch up {
		case "CAPABILITY":
			say("* CAPABILITY %s\r\n%s OK Pre-login capabilities listed, post-login capabilities have more.", id.IMAPCapability, tag)
		case "NOOP":
			say("%s OK NOOP completed.", tag)
		case "ID":
			say("* ID (\"name\" \"Dovecot\")\r\n%s OK ID completed.", tag)
		case "ENABLE":
			say("* ENABLED\r\n%s OK ENABLE ignored in non-authenticated state.", tag)
		case "STARTTLS":
			say("%s BAD TLS support isn't enabled.", tag)
		case "LOGIN":
			args, err := imapArgs(r, arg, func() { say("+ OK") })
			switch {
			case errors.Is(err, errIMAPQuote):
				say("%s BAD Missing '\"'", tag)
			case err != nil:
				return
			case len(args) != 2:
				log.emit(event{Proto: "imap", Port: port, SrcIP: ip, Event: "command", Command: line})
				wrong = true
			default:
				login(tag, args[0], args[1])
			}
		case "AUTHENTICATE":
			mech, initial, hasInitial := strings.Cut(arg, " ")
			switch {
			case arg == "":
				wrong = true
			case !strings.EqualFold(mech, "PLAIN"):
				say("%s NO [ALERT] Unsupported authentication mechanism.", tag)
			default:
				if !hasInitial {
					say("+ ")
					if initial, ok = readLine(r); !ok {
						return
					}
				}
				switch u, p, err := saslPlain(initial); {
				case initial == "*":
					say("%s BAD Authentication aborted by client.", tag)
				case err != nil && hasInitial:
					say("%s NO [ALERT] Invalid base64 data in initial response", tag)
				case err != nil:
					say("%s NO [ALERT] Invalid base64 in response", tag)
				default:
					login(tag, u, p)
				}
			}
		case "LOGOUT":
			say("* BYE Logging out\r\n%s OK Logout completed.", tag)
			return
		default:
			wrong = true
		}
		if !wrong {
			continue
		}
		if bad++; bad >= mailBadLimit {
			say("* BYE Too many invalid IMAP commands.")
			return
		}
		if tag == "" {
			tag = "*"
		}
		say("%s BAD Error in IMAP command received by server.", tag)
	}
}

// imapArgs reads atoms, quoted strings and literals; a literal continues on the
// next line, after the server's go-ahead unless it is written {n+}.
func imapArgs(r *bufio.Reader, s string, goAhead func()) ([]string, error) {
	var out []string
	for len(out) < 8 {
		s = strings.TrimLeft(s, " ")
		if s == "" {
			return out, nil
		}
		switch s[0] {
		case '"':
			var cur []byte
			i := 1
			for ; i < len(s) && s[i] != '"'; i++ {
				if s[i] == '\\' && i+1 < len(s) {
					i++
				}
				cur = append(cur, s[i])
			}
			if i >= len(s) {
				return out, errIMAPQuote
			}
			out, s = append(out, string(cur)), s[i+1:]
		case '{':
			spec, ok := strings.CutSuffix(s[1:], "}")
			if !ok {
				return append(out, s), nil
			}
			num, now := strings.CutSuffix(spec, "+")
			n := smallInt(num)
			if n < 0 || n > imapMaxLiteral {
				return out, errIMAPSize
			}
			if !now {
				goAhead()
			}
			b := make([]byte, n)
			if _, err := io.ReadFull(r, b); err != nil {
				return out, err
			}
			rest, ok := readLine(r)
			if !ok {
				return out, io.ErrUnexpectedEOF
			}
			out, s = append(out, string(b)), rest
		default:
			word, rest, _ := strings.Cut(s, " ")
			out, s = append(out, word), rest
		}
	}
	return out, nil
}
