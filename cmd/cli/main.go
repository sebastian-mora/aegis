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

// envAccessToken supplies an existing OIDC token for authentication
const envAccessToken = "AEGIS_ACCESS_TOKEN"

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

func initFlags() {
	flag.StringVar(&authDomainFlag, "auth-url", "", "URL to the authentication server")
	flag.StringVar(&clientIDFlag, "client-id", "", "Client ID for the authentication server")
	flag.StringVar(&aegisEndpointFlag, "aegis-endpoint", "", "Aegis endpoint")
	flag.BoolVar(&verboseFlag, "verbose", false, "Enable verbose output")
	flag.StringVar(&configPathFlag, "config", filepath.Join(os.Getenv("HOME"), ".config/aegis/config"), "Path to the configuration file")
	flag.StringVar(&keyOutputPathFlag, "key-output-path", filepath.Join(os.Getenv("HOME"), ".ssh"), "Path to save the generated keys")
	flag.StringVar(&ttlFlag, "ttl", "24h", "Time to live for the signed key")
	flag.BoolVar(&deviceCodeFlag, "device-code", false, "Use device code flow for authentication")
	flag.Parse()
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

	if cfg.AegisEndpoint == "" {
		return cfg, fmt.Errorf("missing required config value (aegis-endpoint)")
	}
	// Only needed to log in using interactive authentication
	if os.Getenv(envAccessToken) == "" && (cfg.AuthDomain == "" || cfg.ClientID == "") {
		return cfg, fmt.Errorf("missing required config values (auth-url, client-id)")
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

// login returns an access token, using the cached refresh token if it still works.
func login(cfg ClientConfig) (string, error) {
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
			return "", fmt.Errorf("authentication failed: %w", err)
		}
	}

	// Save refresh token (may have rotated)
	if err := SaveToken(tokenPath, token); err != nil {
		return "", fmt.Errorf("failed to save token: %w", err)
	}

	claims, _ := ParseAccessToken(token.AccessToken)
	fmt.Printf("%s %s\n", paint("User authenticated:", ansiGreen), paintBold(claims.Name))
	fmt.Println()

	return token.AccessToken, nil
}

func run(cfg ClientConfig) error {
	fmt.Println(strings.Repeat("=", 60))
	fmt.Println(paintBold("Aegis SSH Certificate Signer"))
	fmt.Println(strings.Repeat("=", 60))
	fmt.Println()

	// check if an access token is already available in the environment.
	accessToken := os.Getenv(envAccessToken)
	// If no token is provided via the environment, prompt the user to log in interactively.
	if accessToken == "" {
		var err error
		if accessToken, err = login(cfg); err != nil {
			return err
		}
	}

	fmt.Println("Generating Ed25519 key pair...")
	pubKey, privKey, err := signer.NewSSHKeyPair(signer.Ed25519)
	if err != nil {
		return fmt.Errorf("failed to generate key pair: %w", err)
	}
	fmt.Println("Key pair generated successfully")
	fmt.Println()

	fmt.Println("Submitting public key to Aegis for signing...")
	signedPubKey, err := submitPublicKeyForSigning(cfg, accessToken, pubKey)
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

func main() {
	initFlags()

	if err := createAegisConfigDir(); err != nil {
		fatalf("failed to create config directory: %v", err)
	}

	cfg, err := loadClientConfig()
	if err != nil {
		fatalf(err.Error())
	}

	if verboseFlag {
		fmt.Printf("Using configuration: %+v\n", cfg)
	}

	if err := run(cfg); err != nil {
		fatalf(err.Error())
	}
}
