package smtp

import (
	"bufio"
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/zitadel/zitadel/internal/notification/messages"
)

// serve accepts one connection and hands it to the handler.
func serve(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	done := make(chan struct{})
	t.Cleanup(func() {
		close(done)
		listener.Close()
	})
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		handle(conn)
		<-done
	}()
	return listener.Addr().String()
}

func TestEmail_HandleMessage_quitFailsAfterAcceptedData(t *testing.T) {
	host := serve(t, func(conn net.Conn) {
		reader := bufio.NewReader(conn)
		reply := func(line string) { _, _ = io.WriteString(conn, line+"\r\n") }
		reply("220 localhost")
		inData := false
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			switch command := strings.TrimSpace(line); {
			case inData:
				if command == "." {
					inData = false
					reply("250 accepted")
				}
			case command == "DATA":
				inData = true
				reply("354 go ahead")
			case command == "QUIT":
				conn.Close()
				return
			default:
				reply("250 ok")
			}
		}
	})

	channel, err := InitChannel(context.Background(), &Config{SMTP: SMTP{Host: host}, From: "sender@example.com"})
	require.NoError(t, err)
	assert.NoError(t, channel.HandleMessage(&messages.Email{
		Recipients: []string{"recipient@example.com"},
		Subject:    "subject",
		Content:    "content",
	}))
}

func TestInitChannel_silentServer(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		host := serve(t, func(net.Conn) {})
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()

		start := time.Now()
		_, err := InitChannel(ctx, &Config{SMTP: SMTP{Host: host}, Tls: useTLS})
		assert.Error(t, err)
		assert.Less(t, time.Since(start), 5*time.Second)
	}
}
