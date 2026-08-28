// webtransport-protobuf-go-edge/edge/main.go — WebTransport-edge (Go).
//
// Модель (корневой AGENTS.md §1 + webtransport-protobuf-nodejs-server/AGENTS.md «WebTransport-edge» a
// + PROTOCOL.md §2 «Фрейминг» + §5 «Серверный транспорт»):
//
//     [браузер] ⇄ [Go edge: H3/QUIC, ALPN h3, leaf cert] ⇄ [TCP 127.0.0.1] ⇄ [Node]
//
// edge — байт-реле. НЕ ДЕКОДИРУЕТ Envelope, НЕ ЗНАЕТ о бизнес-доменах —
// только читает фреймы с WT-bidi-стрима и перекидывает байты в Node
// (TCP). Это каноническое разделение труда: Node = только бизнес, edge =
// только транспортный шов.
//
// Фрейминг (PROTOCOL.md §2): 4B BE length + payload.
// Максимальный размер фрейма — 65535 (16-bit len — Envelope auth-операций
// единицы-десятки байт; если нужен больший, поднимается до 32-bit, см.
// PROTOCOL.md).
//
// Модель обмена:
//   1 WT bidi stream = 1 exchange (1 request → 1 response → FIN).
//   1 TCP соединение = 1 exchange (со стороны Node).
//   edge: N WT stream'ов (на разных WT-сессиях) → N TCP сокетов к Node.
//
// Конфигурация (env):
//   AWP_EDGE_ADDR          — WebTransport listen addr  (default 127.0.0.1:9443)
//   AWP_EDGE_NODE_ADDR     — Node upstream TCP addr    (default 127.0.0.1:8444)
//   AWP_EDGE_CERT_FILE     — путь к leaf.pem           (default .../webtransport-protobuf-certs/leaf/leaf.pem)
//   AWP_EDGE_KEY_FILE      — путь к leaf.key           (default .../webtransport-protobuf-certs/leaf/leaf.key)
//   AWP_EDGE_PROTOCOL      — application protocol      (default awp-v1)
//
// Запуск:
//   go run ./cmd/edge   (или build → ./bin/edge)
// exit 0 — graceful; exit 1 — fatal (не может поднять listen / не нашёл Node).

package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/webtransport-go"
)

const maxFrame = 64 * 1024 // dev: 64 KB (поднимается по мере нужд)

// ---- framing (PROTOCOL §2) — ОДИН формат для всех концов ----
func frame(p []byte) []byte {
	out := make([]byte, 4+len(p))
	binary.BigEndian.PutUint32(out, uint32(len(p)))
	copy(out[4:], p)
	return out
}
func readFrame(r io.Reader) ([]byte, error) {
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr)
	if n > maxFrame {
		return nil, fmt.Errorf("frame too large: %d", n)
	}
	if n == 0 {
		return nil, fmt.Errorf("empty frame (protocol error)")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func main() {
	edgeAddr := envOr("AWP_EDGE_ADDR", "127.0.0.1:9443")
	nodeAddr := envOr("AWP_EDGE_NODE_ADDR", "127.0.0.1:8444")
	certFile := envOr("AWP_EDGE_CERT_FILE", defaultCertPath)
	keyFile := envOr("AWP_EDGE_KEY_FILE", defaultKeyPath)
	protocol := envOr("AWP_EDGE_PROTOCOL", "awp-v1")

	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		log.Fatalf("edge: load cert: %v (cert=%s key=%s)", err, certFile, keyFile)
	}
	tlsConf := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h3"},
	}

	h3Server := &http3.Server{
		Addr:      edgeAddr,
		TLSConfig: http3.ConfigureTLSConfig(tlsConf),
		QUICConfig: &quic.Config{
			EnableDatagrams:                  true,
			EnableStreamResetPartialDelivery: true,
		},
	}
	webtransport.ConfigureHTTP3Server(h3Server)
	mux := http.NewServeMux()
	// dev-инструмент: видим ВСЕ входящие (method/path/webtransport-protobuf-proto/host/origin + :protocol),
	// чтобы отличить «браузер вообще не пришёл» от «пришёл но с другими параметрами».
	loggingMux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Printf("[edge] REQ method=%s path=%q proto=%s host=%s origin=%s :protocol=%q",
			r.Method, r.URL.Path, r.Proto, r.Host,
			r.Header.Get("Origin"),
			r.Header.Get(":protocol"))
		mux.ServeHTTP(w, r)
	})
	h3Server.Handler = loggingMux

	wt := webtransport.Server{
		ApplicationProtocols: []string{protocol},
		H3:                   h3Server,
		// dev: разрешаем любой origin (dev-Cert + localhost). В проде — Caddy/
		// фронт-прокси доверит origin; edge сам не проверяет.
		CheckOrigin: func(r *http.Request) bool { return true },
	}

	log.Printf("[edge] WT listen=%s → node=%s protocol=%s cert=%s",
		edgeAddr, nodeAddr, protocol, certFile)

	mux.HandleFunc("/awp", func(w http.ResponseWriter, r *http.Request) {
		sess, err := wt.Upgrade(w, r)
		if err != nil {
			log.Printf("[edge]   upgrade failed: %v", err)
			w.WriteHeader(500)
			return
		}
		remote := sess.RemoteAddr().String()
		log.Printf("[edge]   session up: protocol=%s remote=%s",
			sess.SessionState().ApplicationProtocol, remote)

		var exchanges int
		for {
			// idle-политика: нет нового exchange 120 c — закрываем сессию.
			acceptCtx, cancelAccept := context.WithTimeout(r.Context(), 120*time.Second)
			str, err := sess.AcceptStream(acceptCtx)
			cancelAccept()
			if err != nil {
				if exchanges > 0 {
					log.Printf("[edge]   session done: %d exchange(s), last=%v", exchanges, err)
				} else {
					log.Printf("[edge]   session closed before exchange: %v", err)
				}
				sess.CloseWithError(0, "")
				return
			}
			// реле 1 exchange: 1 WT bidi stream → 1 TCP socket to Node (1:1).
			nc, err := net.DialTimeout("tcp", nodeAddr, 3*time.Second)
			if err != nil {
				log.Printf("[edge]   dial node %s failed: %v", nodeAddr, err)
				str.CancelWrite(501)
				str.Close()
				continue
			}
			nc.SetDeadline(time.Now().Add(30 * time.Second))
			req, err := readFrame(str)
			if err != nil {
				log.Printf("[edge]   read req: %v", err)
				nc.Close()
				str.Close()
				continue
			}
			if _, err := nc.Write(frame(req)); err != nil {
				log.Printf("[edge]   write req→node: %v", err)
				nc.Close()
				str.Close()
				continue
			}
			resp, err := readFrame(nc)
			nc.Close()
			if err != nil {
				log.Printf("[edge]   read resp←node: %v", err)
				str.Close()
				continue
			}
			if _, err := str.Write(frame(resp)); err != nil {
				log.Printf("[edge]   write resp→client: %v", err)
				str.Close()
				continue
			}
			exchanges++
			str.Close() // FIN клиенту после ответа
			log.Printf("[edge]   exchange ok #%d: %d req → %d resp", exchanges, len(req), len(resp))
		}
	})

	go func() {
		defer func() { log.Printf("[edge] stopped") }()
		if err := wt.ListenAndServe(); err != nil {
			log.Printf("[edge] listen: %v", err)
			os.Exit(1)
		}
	}()
	<-make(chan struct{}) // блок: пока не SIGKILL/exit сверху
}

// Путь к leaf-сертификату. Вычисляется относительно CWD (workspace-root или webtransport-protobuf-go-edge/).
// В проде — override через AWP_EDGE_CERT_FILE (не зависит от layout).
func defaultLocal(relInsideWorkspace, relFromEdge string) string {
	// Если запущен из workspace root — webtransport-protobuf-certs/leaf/leaf.pem.
	// Если из webtransport-protobuf-go-edge/ — ../webtransport-protobuf-certs/leaf/leaf.pem.
	if _, err := os.Stat(relInsideWorkspace); err == nil {
		return relInsideWorkspace
	}
	return relFromEdge
}

var defaultCertPath = defaultLocal("webtransport-protobuf-certs/leaf/leaf.pem", "../webtransport-protobuf-certs/leaf/leaf.pem")

var defaultKeyPath = defaultLocal("webtransport-protobuf-certs/leaf/leaf.key", "../webtransport-protobuf-certs/leaf/leaf.key")
