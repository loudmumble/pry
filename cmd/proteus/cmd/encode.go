package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/loudmumble/proteus/internal/proxy"
	"github.com/spf13/cobra"
)

var encodeEncoding string
var encodeInput string
var encodeListEncodings bool

var encodeCmd = &cobra.Command{
	Use:   "encode",
	Short: "Encode data (base64, URL, hex, HTML, etc.)",
	Long: `Encode input data using various encoding schemes.
Supports base64, URL, hex, HTML entities, unicode, octal, binary, gzip, deflate.`,
	Example: `  # Base64 encode a string
  proteus encode -i "hello world"

  # URL-encode with specific encoding
  proteus encode --encoding url -i "key=value&foo=bar"

  # Hex-encode from stdin
  echo "secret" | proteus encode --encoding hex

  # List all supported encodings
  proteus encode --list`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if encodeListEncodings {
			encodings := proxy.SupportedEncodings()
			for _, e := range encodings {
				fmt.Fprintln(cmd.OutOrStdout(), e)
			}
			return nil
		}

		input := encodeInput
		if input == "" && !isTerminal() {
			data, err := io.ReadAll(os.Stdin)
			if err == nil {
				input = strings.TrimRight(string(data), "\n")
			}
		}
		if input == "" {
			return fmt.Errorf("--input or stdin required")
		}

		result, err := proxy.Encode(input, encodeEncoding)
		if err != nil {
			return err
		}

		fmt.Fprintln(cmd.OutOrStdout(), result)
		return nil
	},
}

var decodeCmd = &cobra.Command{
	Use:   "decode",
	Short: "Decode data (base64, URL, hex, HTML, etc.)",
	Long:  "Decode input data using various encoding schemes. Supports base64, URL, hex, HTML, unicode, and more.",
	Example: `  # Decode base64 data
  proteus decode -i "aGVsbG8gd29ybGQ="

  # URL-decode
  proteus decode --encoding url -i "hello%20world"

  # Decode from stdin
  echo "48656c6c6f" | proteus decode --encoding hex`,
	RunE: func(cmd *cobra.Command, args []string) error {
		input := encodeInput
		if input == "" && !isTerminal() {
			data, err := io.ReadAll(os.Stdin)
			if err == nil {
				input = strings.TrimRight(string(data), "\n")
			}
		}
		if input == "" {
			return fmt.Errorf("--input or stdin required")
		}

		result, err := proxy.Decode(input, encodeEncoding)
		if err != nil {
			return err
		}

		fmt.Fprintln(cmd.OutOrStdout(), result)
		return nil
	},
}

var hashInput string
var hashAlgorithm string
var hashAll bool

var hashCmd = &cobra.Command{
	Use:   "hash",
	Short: "Hash data (md5, sha1, sha256, sha512)",
	Long:  "Compute cryptographic hashes of input data. Supports md5, sha1, sha256, sha384, sha512.",
	Example: `  # SHA256 hash of a string
  proteus hash -i "password123" --algorithm sha256

  # Compute all hashes at once
  proteus hash -i "test" --all

  # Hash from stdin
  echo "data" | proteus hash --algorithm md5`,
	RunE: func(cmd *cobra.Command, args []string) error {
		input := hashInput
		if input == "" && !isTerminal() {
			data, err := io.ReadAll(os.Stdin)
			if err == nil {
				input = strings.TrimRight(string(data), "\n")
			}
		}
		if input == "" {
			return fmt.Errorf("--input or stdin required")
		}

		if hashAll || hashAlgorithm == "" {
			hashes := proxy.HashAll(input)
			output, _ := json.MarshalIndent(hashes, "", "  ")
			fmt.Fprintln(cmd.OutOrStdout(), string(output))
			return nil
		}

		result, err := proxy.Hash(input, hashAlgorithm)
		if err != nil {
			return err
		}
		fmt.Fprintln(cmd.OutOrStdout(), result)
		return nil
	},
}

var hmacInput string
var hmacKey string
var hmacAlgorithm string

var hmacCmd = &cobra.Command{
	Use:   "hmac",
	Short: "Compute HMAC (hmac-sha1, hmac-sha256, hmac-sha512)",
	Example: `  proteus hmac -i "message" --key "secret" --algorithm hmac-sha256
  echo "data" | proteus hmac --key "mykey" --algorithm hmac-sha512`,
	RunE: func(cmd *cobra.Command, args []string) error {
		input := hmacInput
		if input == "" && !isTerminal() {
			data, err := io.ReadAll(os.Stdin)
			if err == nil {
				input = strings.TrimRight(string(data), "\n")
			}
		}
		if input == "" {
			return fmt.Errorf("--input or stdin required")
		}
		if hmacKey == "" {
			return fmt.Errorf("--key is required for HMAC")
		}
		if hmacAlgorithm == "" {
			hmacAlgorithm = "hmac-sha256"
		}

		result, err := proxy.HMAC(input, hmacKey, hmacAlgorithm)
		if err != nil {
			return err
		}
		fmt.Fprintln(cmd.OutOrStdout(), result)
		return nil
	},
}

var jwtInput string

var jwtDecodeCmd = &cobra.Command{
	Use:   "jwt-decode",
	Short: "Decode a JWT token into header, payload, and signature",
	Example: `  proteus jwt-decode -i "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
  echo "eyJ..." | proteus jwt-decode`,
	RunE: func(cmd *cobra.Command, args []string) error {
		input := jwtInput
		if input == "" && !isTerminal() {
			data, err := io.ReadAll(os.Stdin)
			if err == nil {
				input = strings.TrimRight(string(data), "\n")
			}
		}
		if input == "" {
			return fmt.Errorf("--input or stdin required")
		}

		result, err := proxy.JWTDecodeString(input)
		if err != nil {
			return err
		}
		fmt.Fprintln(cmd.OutOrStdout(), result)
		return nil
	},
}

var smartDecodeInput string

var smartDecodeCmd = &cobra.Command{
	Use:   "smart-decode",
	Short: "Auto-detect and recursively decode input",
	Long:  "Automatically detect encoding layers and recursively decode input. Useful for analyzing obfuscated payloads.",
	Example: `  # Decode a multi-layer encoded string
  proteus smart-decode -i "YUdWc2JHOD0="

  # Decode from stdin
  echo "dGVzdA==" | proteus smart-decode`,
	RunE: func(cmd *cobra.Command, args []string) error {
		input := smartDecodeInput
		if input == "" && !isTerminal() {
			data, err := io.ReadAll(os.Stdin)
			if err == nil {
				input = strings.TrimRight(string(data), "\n")
			}
		}
		if input == "" {
			return fmt.Errorf("--input or stdin required")
		}

		final, steps := proxy.SmartDecode(input)
		output, _ := json.MarshalIndent(map[string]interface{}{
			"original": input,
			"final":    final,
			"steps":    steps,
			"depth":    len(steps),
		}, "", "  ")

		fmt.Fprintln(cmd.OutOrStdout(), string(output))
		return nil
	},
}

func init() {
	encodeCmd.Flags().StringVar(&encodeEncoding, "encoding", "base64", "Encoding type")
	encodeCmd.Flags().StringVarP(&encodeInput, "input", "i", "", "Input string")
	encodeCmd.Flags().BoolVar(&encodeListEncodings, "list", false, "List supported encodings")
	rootCmd.AddCommand(encodeCmd)

	decodeCmd.Flags().StringVar(&encodeEncoding, "encoding", "base64", "Encoding type")
	decodeCmd.Flags().StringVarP(&encodeInput, "input", "i", "", "Input string")
	rootCmd.AddCommand(decodeCmd)

	hashCmd.Flags().StringVarP(&hashInput, "input", "i", "", "Input string")
	hashCmd.Flags().StringVar(&hashAlgorithm, "algorithm", "", "Hash algorithm (md5, sha1, sha256, sha384, sha512)")
	hashCmd.Flags().BoolVar(&hashAll, "all", false, "Compute all hashes")
	rootCmd.AddCommand(hashCmd)

	smartDecodeCmd.Flags().StringVarP(&smartDecodeInput, "input", "i", "", "Input string")
	rootCmd.AddCommand(smartDecodeCmd)

	hmacCmd.Flags().StringVarP(&hmacInput, "input", "i", "", "Input string")
	hmacCmd.Flags().StringVar(&hmacKey, "key", "", "HMAC secret key")
	hmacCmd.Flags().StringVar(&hmacAlgorithm, "algorithm", "hmac-sha256", "HMAC algorithm (hmac-sha1, hmac-sha256, hmac-sha512)")
	rootCmd.AddCommand(hmacCmd)

	jwtDecodeCmd.Flags().StringVarP(&jwtInput, "input", "i", "", "JWT token string")
	rootCmd.AddCommand(jwtDecodeCmd)
}
