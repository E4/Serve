package main

import (
  "crypto/ecdsa"
  "crypto/elliptic"
  "crypto/rand"
  "crypto/tls"
  "crypto/x509"
  "crypto/x509/pkix"
  "encoding/pem"
  "fmt"
  "log"
  "math/big"
  "net"
  "net/http"
  "os"
  "path/filepath"
  "strconv"
  "strings"
  "time"
)

type RestrictedFileSystem struct {
  FileSystem  http.FileSystem
  AllowSource bool
}

/* serve static files (development only) */
func staticFileServer(servePath string) http.Handler {
  fs := http.FileServer(RestrictedFileSystem{http.Dir(servePath), true})
  return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    log.Println(r.Method, r.URL.Path, r.URL.RawQuery)
    fullPath := filepath.Join(servePath, r.URL.Path)
    info, err := os.Stat(fullPath)
    if err != nil || info.IsDir() {
      http.ServeFile(w, r, filepath.Join(servePath, "index.html"))
      return
    }
    fs.ServeHTTP(w, r)
  })
}

func (rfs RestrictedFileSystem) Open(path string) (http.File, error) {
  if strings.HasPrefix(path, "/src") && rfs.AllowSource == false {
    return rfs.BadRequest()
  }
  f, err := rfs.FileSystem.Open(path)
  if err != nil {
    return rfs.BadRequest()
  }
  s, err := f.Stat()
  if err != nil {
    return rfs.BadRequest()
  }
  if !s.IsDir() {
    return f, nil
  }
  index := strings.TrimSuffix(path, "/") + "/index.html"
  if _, err := rfs.FileSystem.Open(index); err != nil {
    return rfs.BadRequest()
  }
  return f, nil
}

func (rfs RestrictedFileSystem) BadRequest() (http.File, error) {
  f, err := rfs.FileSystem.Open("404.html")
  if err != nil {
    return nil, err
  }
  return f, nil
}

func makeSelfSignedCert() (tls.Certificate, error) {
  priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
  if err != nil {
    return tls.Certificate{}, err
  }

  now := time.Now()
  serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
  if err != nil {
    return tls.Certificate{}, err
  }

  template := x509.Certificate{
    SerialNumber: serial,
    Subject:      pkix.Name{CommonName: "localhost"},
    NotBefore:    now.Add(-time.Hour),
    NotAfter:     now.Add(365 * 24 * time.Hour),

    KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
    ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},

    IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
    DNSNames:    []string{"localhost"},
  }

  der, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
  if err != nil {
    return tls.Certificate{}, err
  }
  certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

  keyBytes, err := x509.MarshalPKCS8PrivateKey(priv)
  if err != nil {
    return tls.Certificate{}, err
  }
  keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyBytes})

  return tls.X509KeyPair(certPEM, keyPEM)
}

func getCwd() string {
  if wd, err := os.Getwd(); err == nil {
    return wd
  }
  return "."
}

const DefaultHTTPPort = 80
const DefaultHTTPSPort = 443

func SetupRoutes(mux *http.ServeMux) {
  mux.Handle("/", staticFileServer(getCwd()))
}

func listenHTTP(mux *http.ServeMux, port int, errs chan<- error) {
  addr := fmt.Sprintf(":%v", port)
  log.Printf("starting HTTP server on %s (serving %s)\n", addr, getCwd())
  errs <- http.ListenAndServe(addr, mux)
}

func listenHTTPS(mux *http.ServeMux, port int, errs chan<- error) {
  addr := fmt.Sprintf(":%v", port)
  log.Printf("starting HTTPS server on %s (serving %s)\n", addr, getCwd())

  cert, err := makeSelfSignedCert()
  if err != nil {
    log.Fatalf("cert: %v", err)
  }

  srv := &http.Server{
    Addr:    addr,
    Handler: mux,
    TLSConfig: &tls.Config{
      Certificates: []tls.Certificate{cert},
    },
  }

  errs <- srv.ListenAndServeTLS("", "")
}

type ServerConfig struct {
  EnableHTTP  bool
  HTTPPort    int
  EnableHTTPS bool
  HTTPSPort   int
}

func parseArgs(args []string) ServerConfig {
  cfg := ServerConfig{
    EnableHTTP:  true,
    HTTPPort:    DefaultHTTPPort,
    EnableHTTPS: true,
    HTTPSPort:   DefaultHTTPSPort,
  }
  if len(args) == 0 {
    return cfg // default: both on defaults
  }

  // If any args are present, start from “nothing” and only enable per tokens provided.
  cfg.EnableHTTP, cfg.EnableHTTPS = false, false

  for _, raw := range args {
    token := strings.ToLower(strings.TrimSpace(raw))
    if token == "" {
      continue
    }
    parts := strings.SplitN(token, ":", 2)
    name := parts[0]
    var portStr string
    if len(parts) == 2 {
      portStr = parts[1]
    }

    switch name {
    case "http":
      cfg.EnableHTTP = true
      if portStr != "" {
        p, err := parsePort(portStr)
        if err != nil {
          log.Fatalf("invalid http port %q: %v", portStr, err)
        }
        cfg.HTTPPort = p
      } else {
        cfg.HTTPPort = DefaultHTTPPort
      }
    case "https":
      cfg.EnableHTTPS = true
      if portStr != "" {
        p, err := parsePort(portStr)
        if err != nil {
          log.Fatalf("invalid https port %q: %v", portStr, err)
        }
        cfg.HTTPSPort = p
      } else {
        cfg.HTTPSPort = DefaultHTTPSPort
      }
    default:
      log.Fatalf("unknown argument %q (use http[:PORT] and/or https[:PORT])", raw)
    }
  }

  // If user explicitly passed only one token, the other remains disabled — as intended.
  return cfg
}

func parsePort(s string) (int, error) {
  p, err := strconv.Atoi(s)
  if err != nil {
    return 0, err
  }
  if p <= 0 || p > 65535 {
    return 0, fmt.Errorf("port out of range: %d", p)
  }
  return p, nil
}

func main() {
  cfg := parseArgs(os.Args[1:])
  mux := http.NewServeMux()
  SetupRoutes(mux)

  errs := make(chan error, 2)

  if cfg.EnableHTTP {
    go listenHTTP(mux, cfg.HTTPPort, errs)
  }
  if cfg.EnableHTTPS {
    go listenHTTPS(mux, cfg.HTTPSPort, errs)
  }

  if !cfg.EnableHTTP && !cfg.EnableHTTPS {
    log.Fatal("nothing to serve: specify http[:PORT] and/or https[:PORT]")
  }

  log.Println("main", fmt.Sprintf("%v", <-errs))
}
