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
  "strings"
  "time"
)


type RestrictedFileSystem struct {
    FileSystem http.FileSystem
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
  if strings.HasPrefix(path,"/src") && rfs.AllowSource==false { return rfs.BadRequest() }
  f, err := rfs.FileSystem.Open(path)
  if err != nil { return rfs.BadRequest() }

  s, err := f.Stat()
  if err != nil { return rfs.BadRequest() }

  if !s.IsDir() { return f, nil }

  index := strings.TrimSuffix(path, "/") + "/index.html"
  if _, err := rfs.FileSystem.Open(index); err != nil { return rfs.BadRequest() }

  return f, nil
}


func (rfs RestrictedFileSystem) BadRequest() (http.File, error) {
  f, err := rfs.FileSystem.Open("404.html")
  if err != nil { return nil, err }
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


const HttpPort = 80
const HttpsPort = 443

func SetupRoutes(mux *http.ServeMux) {
  mux.Handle("/", staticFileServer("./static"))
}


func listenHTTP(mux *http.ServeMux, errs chan<- error) {
  log.Println("starting HTTP server")
  errs <- http.ListenAndServe(fmt.Sprintf(":%v",HttpPort), mux)
}

func listenHTTPS(mux *http.ServeMux, errs chan<- error) {
  log.Println("starting HTTPS server")
  cert, err := makeSelfSignedCert()

  if err != nil { log.Fatalf("cert: %v", err) }

  srv := &http.Server{
    Addr:    fmt.Sprintf(":%v", HttpsPort),
    Handler: mux,
    TLSConfig: &tls.Config{
      Certificates: []tls.Certificate{cert},
    },
  }

  errs <- srv.ListenAndServeTLS("", "")
}



func main() {
  log.Println(getCwd());
  mux := http.NewServeMux()
  SetupRoutes(mux)
  errs := make(chan error)
  go listenHTTP(mux, errs)



  go listenHTTPS(mux, errs)
  log.Println("main",fmt.Sprintf("%v",<-errs))
}
