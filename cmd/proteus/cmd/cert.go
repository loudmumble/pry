package cmd

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"

	"github.com/loudmumble/proteus/internal/output"
	"github.com/loudmumble/proteus/internal/proxy"
	"github.com/spf13/cobra"
)

var certCmd = &cobra.Command{
	Use:   "cert",
	Short: "Manage MITM CA certificates",
	Long: `Manage the CA certificate used for TLS MITM interception.

Use 'cert export' to print the CA certificate in PEM format (for browser import).
Use 'cert import' to add a trusted upstream CA certificate.`,
}

var certExportCmd = &cobra.Command{
	Use:   "export",
	Short: "Export the MITM CA certificate in PEM format",
	Long: `Print the Proteus MITM CA certificate to stdout in PEM format.
Import this certificate into your browser or system trust store to intercept HTTPS.`,
	Example: `  # Print CA certificate to terminal
  proteus cert export

  # Save CA certificate to a file
  proteus cert export > proteus-ca.pem

  # Import directly on macOS
  proteus cert export > /tmp/proteus-ca.pem && \
    sudo security add-trusted-cert -d -r trustRoot \
    -k /Library/Keychains/System.keychain /tmp/proteus-ca.pem`,
	RunE: func(cmd *cobra.Command, args []string) error {
		caDir := filepath.Join(os.Getenv("HOME"), ".proteus")
		ca, err := proxy.LoadOrCreateCA(caDir)
		if err != nil {
			return fmt.Errorf("failed to load/create CA: %w", err)
		}

		certPEM := ca.CertPEM()
		if len(certPEM) == 0 {
			return fmt.Errorf("CA certificate is empty")
		}

		fmt.Fprint(cmd.OutOrStdout(), string(certPEM))

		// Print browser installation instructions to stderr
		stderr := cmd.ErrOrStderr()
		c := func(color, text string) string { return output.ColorWrap(color, text) }

		fmt.Fprintln(stderr)
		fmt.Fprintln(stderr, c(output.Dim, "# CA certificate printed above in PEM format."))
		fmt.Fprintln(stderr, c(output.Dim, "# To save: proteus cert export > proteus-ca.pem"))
		fmt.Fprintln(stderr)

		// Rich browser installation box
		fmt.Fprintln(stderr, c(output.Cyan, "┌─ Browser Installation Instructions ─────────────────────────┐"))
		fmt.Fprintln(stderr, c(output.Cyan, "│")+fmt.Sprintf("  %-8s %s", c(output.Bold, "Chrome"), ": Settings → Privacy → Manage Certs → Import    ")+c(output.Cyan, "│"))
		fmt.Fprintln(stderr, c(output.Cyan, "│")+fmt.Sprintf("  %-8s %s", c(output.Bold, "Firefox"), ": Settings → Privacy → View Certs → Import      ")+c(output.Cyan, "│"))
		fmt.Fprintln(stderr, c(output.Cyan, "│")+fmt.Sprintf("  %-8s %s", c(output.Bold, "Safari"), ": Keychain Access → File → Import Items          ")+c(output.Cyan, "│"))
		fmt.Fprintln(stderr, c(output.Cyan, "│")+fmt.Sprintf("  %-8s %s", c(output.Bold, "macOS"), ": sudo security add-trusted-cert -d -r trustRoot ")+c(output.Cyan, "│"))
		fmt.Fprintln(stderr, c(output.Cyan, "│")+fmt.Sprintf("  %-8s %s", c(output.Bold, "Windows"), ": certmgr.msc → Trusted Root → Import            ")+c(output.Cyan, "│"))
		fmt.Fprintln(stderr, c(output.Cyan, "│")+fmt.Sprintf("  %-8s %s", c(output.Bold, "Linux"), ": cp ca.pem /usr/local/share/ca-certificates/    ")+c(output.Cyan, "│"))
		fmt.Fprintln(stderr, c(output.Cyan, "│")+fmt.Sprintf("  %8s %s", "", "  then: sudo update-ca-certificates               ")+c(output.Cyan, "│"))
		fmt.Fprintln(stderr, c(output.Cyan, "└──────────────────────────────────────────────────────────────┘"))

		return nil
	},
}

var certImportFile string

var certImportCmd = &cobra.Command{
	Use:   "import",
	Short: "Import a trusted upstream CA certificate",
	Long: `Add a trusted CA certificate for upstream server connections.

The imported certificate will be used to verify upstream server TLS certificates
instead of the system default pool. This is useful when testing against servers
with self-signed or internal CA certificates.

The certificate is stored in ~/.proteus/trusted-cas/ and loaded at proxy startup.`,
	Example: `  # Import a self-signed CA certificate
  proteus cert import -f server-ca.pem

  # Import corporate internal CA
  proteus cert import -f /etc/pki/corporate-ca.pem`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if certImportFile == "" {
			return fmt.Errorf("--file flag is required")
		}

		pemData, err := os.ReadFile(certImportFile)
		if err != nil {
			return fmt.Errorf("reading certificate file: %w", err)
		}

		// Validate it's a valid PEM certificate
		block, _ := pem.Decode(pemData)
		if block == nil {
			return fmt.Errorf("no PEM data found in %s", certImportFile)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fmt.Errorf("invalid certificate: %w", err)
		}

		// Store in trusted-cas directory
		caDir := filepath.Join(os.Getenv("HOME"), ".proteus", "trusted-cas")
		if err := os.MkdirAll(caDir, 0700); err != nil {
			return fmt.Errorf("creating trusted-cas directory: %w", err)
		}

		destPath := filepath.Join(caDir, filepath.Base(certImportFile))
		if err := os.WriteFile(destPath, pemData, 0644); err != nil {
			return fmt.Errorf("saving certificate: %w", err)
		}

		fmt.Fprintf(cmd.OutOrStdout(), "Imported CA certificate: %s\n", cert.Subject.CommonName)
		fmt.Fprintf(cmd.OutOrStdout(), "  Issuer:  %s\n", cert.Issuer.CommonName)
		fmt.Fprintf(cmd.OutOrStdout(), "  Valid:   %s to %s\n", cert.NotBefore.Format("2006-01-02"), cert.NotAfter.Format("2006-01-02"))
		fmt.Fprintf(cmd.OutOrStdout(), "  Stored:  %s\n", destPath)
		fmt.Fprintf(cmd.OutOrStdout(), "\nThis CA will be used for upstream connections on next proxy start.\n")
		return nil
	},
}

// LoadUpstreamCAs loads all trusted CA certificates from the config directory.
func LoadUpstreamCAs() (*x509.CertPool, error) {
	caDir := filepath.Join(os.Getenv("HOME"), ".proteus", "trusted-cas")
	entries, err := os.ReadDir(caDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}

	if len(entries) == 0 {
		return nil, nil
	}

	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}

	loaded := 0
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		pemData, err := os.ReadFile(filepath.Join(caDir, entry.Name()))
		if err != nil {
			continue
		}
		if pool.AppendCertsFromPEM(pemData) {
			loaded++
		}
	}

	if loaded == 0 {
		return nil, nil
	}

	return pool, nil
}

func init() {
	certImportCmd.Flags().StringVarP(&certImportFile, "file", "f", "", "Path to PEM certificate file")
	certCmd.AddCommand(certExportCmd)
	certCmd.AddCommand(certImportCmd)
	rootCmd.AddCommand(certCmd)
}
