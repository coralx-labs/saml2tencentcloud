package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strings"
	"sync"

	"github.com/chromedp/cdproto"
	"github.com/chromedp/cdproto/target"
	"github.com/chromedp/chromedp"
)

// The allocator reports its local DevTools address before forwarding browser logs.
// Retain only that address, never the logs.
type browserAddress struct {
	mu  sync.Mutex
	url string
}

func (a *browserAddress) Write(data []byte) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.url == "" {
		if line, ok := strings.CutPrefix(string(data), "DevTools listening on "); ok {
			u, err := url.Parse(strings.TrimSpace(line))
			if err == nil && u.Scheme == "ws" && u.User == nil && u.Port() != "" &&
				net.ParseIP(u.Hostname()).IsLoopback() && strings.HasPrefix(u.Path, "/devtools/browser/") {
				a.url = u.String()
			}
		}
	}
	return len(data), nil
}

func (a *browserAddress) dial(ctx context.Context) (*browserSessions, error) {
	a.mu.Lock()
	address := a.url
	a.mu.Unlock()
	if address == "" {
		return nil, errors.New("browser did not report a local DevTools address")
	}
	conn, err := chromedp.DialContext(ctx, address)
	if err != nil {
		return nil, errors.New("could not connect to browser DevTools for new tabs")
	}
	s := &browserSessions{conn: conn, events: make(chan browserSessionEvent, 32), replies: make(chan *cdproto.Message, 1), done: make(chan struct{})}
	go s.read(ctx)
	return s, nil
}

type browserSessionEvent struct {
	session target.SessionID
	value   any
}

type browserSessions struct {
	conn    *chromedp.Conn
	events  chan browserSessionEvent
	replies chan *cdproto.Message
	done    chan struct{}
	id      int64
}

func (s *browserSessions) read(ctx context.Context) {
	defer close(s.done)
	for {
		msg := new(cdproto.Message)
		if err := s.conn.Read(ctx, msg); err != nil {
			return
		}
		if msg.ID != 0 {
			select {
			case s.replies <- msg:
			case <-ctx.Done():
				return
			}
			continue
		}
		switch msg.Method {
		case "Target.attachedToTarget", "Fetch.requestPaused":
			value, err := cdproto.UnmarshalMessage(msg)
			if err != nil {
				return
			}
			select {
			case s.events <- browserSessionEvent{msg.SessionID, value}:
			default:
				return
			}
		}
	}
}

// Commands run serially from the browser login loop; the reader demultiplexes events and replies.
type browserSessionExecutor struct {
	*browserSessions
	session target.SessionID
}

func (s *browserSessions) executor(session target.SessionID) *browserSessionExecutor {
	return &browserSessionExecutor{s, session}
}

func (s *browserSessionExecutor) Execute(ctx context.Context, method string, params, result any) error {
	var payload []byte
	if params != nil {
		var err error
		payload, err = json.Marshal(params)
		if err != nil {
			return err
		}
	}
	s.id++
	if err := s.conn.Write(ctx, &cdproto.Message{ID: s.id, SessionID: s.session, Method: cdproto.MethodType(method), Params: payload}); err != nil {
		return err
	}
	select {
	case msg := <-s.replies:
		if msg.ID != s.id {
			return errors.New("unexpected browser DevTools reply")
		}
		if msg.Error != nil {
			return msg.Error
		}
		if result != nil {
			return json.Unmarshal(msg.Result, result)
		}
		return nil
	case <-s.done:
		return errors.New("browser DevTools connection ended")
	case <-ctx.Done():
		return ctx.Err()
	}
}
