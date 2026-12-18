package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sebastian-mora/aegis/client"
	"github.com/sebastian-mora/aegis/internal/signer"
	"golang.org/x/oauth2"
)

var (
	verboseFlag       bool
	authDomainFlag    string
	clientIDFlag      string
	aegisEndpointFlag string
	configPathFlag    string
	keyOutputPathFlag string
	ttlFlag           string
	deviceCodeFlag    bool
)

// addCommonFlags registers the flags shared by every command.
func addCommonFlags(fs *flag.FlagSet) {
	fs.StringVar(&authDomainFlag, "auth-url", "", "URL to the authentication server")
	fs.StringVar(&clientIDFlag, "client-id", "", "Client ID for the authentication server")
	fs.StringVar(&aegisEndpointFlag, "aegis-endpoint", "", "Aegis endpoint")
	fs.BoolVar(&verboseFlag, "verbose", false, "Enable verbose output")
	fs.StringVar(&configPathFlag, "config", filepath.Join(os.Getenv("HOME"), ".config/aegis/config"), "Path to the configuration file")
	fs.BoolVar(&deviceCodeFlag, "device-code", false, "Use device code flow for authentication")
}

func loadClientConfig() (ClientConfig, error) {
	cfg := loadConfig(configPathFlag)

	// Override with CLI flags if provided
	if authDomainFlag != "" {
		cfg.AuthDomain = authDomainFlag
	}
	if clientIDFlag != "" {
		cfg.ClientID = clientIDFlag
	}
	if aegisEndpointFlag != "" {
		cfg.AegisEndpoint = aegisEndpointFlag
	}
	if keyOutputPathFlag != "" {
		cfg.KeyOutputPath = keyOutputPathFlag
	}
	if ttlFlag != "" {
		parsedTTL, err := time.ParseDuration(ttlFlag)
		if err != nil {
			return cfg, fmt.Errorf("invalid TTL: %w", err)
		}
		cfg.TTL = parsedTTL
	}

	if cfg.AuthDomain == "" || cfg.ClientID == "" || cfg.AegisEndpoint == "" {
		return cfg, fmt.Errorf("missing required config values (auth-url, client-id, aegis-endpoint)")
	}

	if deviceCodeFlag {
		cfg.AuthenticationMethod = "device_code"
	}

	return cfg, nil
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "\n%s ", paint("[ERROR]", ansiRed))
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	fmt.Fprintf(os.Stderr, "\n")
	os.Exit(1)
}

func WriteKeyToFile(path, key string) error {
	return os.WriteFile(path, []byte(key), 0600)
}

func getAuthenticator(cfg ClientConfig) Authenticator {
	if cfg.AuthenticationMethod == "device_code" {
		return &DeviceCodeAuthenticator{}
	}
	return &PKCEAuthenticator{}
}

// authenticate returns a fresh token, using the cached refresh token when possible and falling back
// to a full login. The refresh token is cached for the next run.
func authenticate(cfg ClientConfig) (*oauth2.Token, error) {
	tokenPath := filepath.Join(filepath.Dir(configPathFlag), "token.json")
	cached, err := LoadToken(tokenPath)
	auth := getAuthenticator(cfg)

	var token *oauth2.Token

	// Try to refresh using cached refresh token
	if err == nil && cached != nil && cached.RefreshToken != "" {
		token, err = RefreshAccessToken(cfg, cached.RefreshToken)
		if err != nil {
			// Refresh failed (token revoked/expired), need full re-auth
			fmt.Println(paint("Session expired, re-authenticating...", ansiYellow))
			token = nil
		}
	}

	// If no valid token, do full authentication
	if token == nil {
		token, err = auth.Authenticate(cfg)
		if err != nil {
			return nil, fmt.Errorf("authentication failed: %w", err)
		}
	}

	// Save refresh token (may have rotated)
	if err := SaveToken(tokenPath, token); err != nil {
		return nil, fmt.Errorf("failed to save token: %w", err)
	}

	return token, nil
}

func run(cfg ClientConfig) error {
	fmt.Println(strings.Repeat("=", 60))
	fmt.Println(paintBold("Aegis SSH Certificate Signer"))
	fmt.Println(strings.Repeat("=", 60))
	fmt.Println()

	token, err := authenticate(cfg)
	if err != nil {
		return err
	}

	claims, _ := ParseAccessToken(token.AccessToken)
	fmt.Printf("%s %s\n", paint("User authenticated:", ansiGreen), paintBold(claims.Name))
	fmt.Println()

	fmt.Println("Generating Ed25519 key pair...")
	pubKey, privKey, err := signer.NewSSHKeyPair(signer.Ed25519)
	if err != nil {
		return fmt.Errorf("failed to generate key pair: %w", err)
	}
	fmt.Println("Key pair generated successfully")
	fmt.Println()

	fmt.Println("Submitting public key to Aegis for signing...")
	signedPubKey, err := submitPublicKeyForSigning(cfg, token.AccessToken, pubKey)
	if err != nil {
		return fmt.Errorf("signing failed: %w", err)
	}
	fmt.Println("Certificate signed successfully")

	err = saveKeyPair(cfg, pubKey, string(signedPubKey), privKey)
	if err != nil {
		return fmt.Errorf("failed to save key pair: %w", err)
	}

	fmt.Println("SSH keys saved to:")
	fmt.Printf("  %s/aegis.pub\n", cfg.KeyOutputPath)
	fmt.Printf("  %s/aegis\n", cfg.KeyOutputPath)
	fmt.Printf("  %s/aegis-cert.pub\n", cfg.KeyOutputPath)
	fmt.Println()
	fmt.Println(strings.Repeat("=", 60))
	fmt.Println(paintBold(paint("Done! You can now use your SSH certificate to authenticate.", ansiGreen)))
	fmt.Println(strings.Repeat("=", 60))

	return nil
}

func saveKeyPair(cfg ClientConfig, pubKey, signedPubKey, privKey string) error {
	files := map[string]string{
		"aegis.pub":      pubKey,
		"aegis":          privKey,
		"aegis-cert.pub": signedPubKey,
	}

	for name, content := range files {
		path := filepath.Join(cfg.KeyOutputPath, name)
		if err := WriteKeyToFile(path, content); err != nil {
			return fmt.Errorf("failed to write %s: %v", name, err)
		}
	}

	return nil
}

func submitPublicKeyForSigning(cfg ClientConfig, token string, pubKey string) ([]byte, error) {
	aegisClient := client.NewAegisClient(cfg.AegisEndpoint, token)
	return aegisClient.SubmitPublicKey(client.PublicKeySignRequest{
		PublicKey: pubKey,
		TTL:       cfg.TTL,
	})
}

// mustLoadConfig loads the client config, exiting if it is invalid. Call it after parsing flags.
func mustLoadConfig() ClientConfig {
	if err := createAegisConfigDir(); err != nil {
		fatalf("failed to create config directory: %v", err)
	}

	cfg, err := loadClientConfig()
	if err != nil {
		fatalf("%v", err)
	}

	if verboseFlag {
		fmt.Printf("Using configuration: %+v\n", cfg)
	}

	return cfg
}

func signCmd(args []string) {
	fs := flag.NewFlagSet("aegis", flag.ExitOnError)
	addCommonFlags(fs)
	fs.StringVar(&keyOutputPathFlag, "key-output-path", filepath.Join(os.Getenv("HOME"), ".ssh"), "Path to save the generated keys")
	fs.StringVar(&ttlFlag, "ttl", "24h", "Time to live for the signed key")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage:")
		fmt.Fprintln(fs.Output(), "  aegis [flags]         Sign a new SSH certificate")
		fmt.Fprintln(fs.Output(), "  aegis audit [flags]   Show recently signed certificates")
		fmt.Fprintln(fs.Output(), "\nFlags:")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	if fs.NArg() > 0 {
		fatalf("unexpected argument: %s", fs.Arg(0))
	}

	if err := run(mustLoadConfig()); err != nil {
		fatalf("%v", err)
	}
}

func main() {
	args := os.Args[1:]
	if len(args) > 0 && args[0] == "audit" {
		auditCmd(args[1:])
		return
	}
	signCmd(args)
}
