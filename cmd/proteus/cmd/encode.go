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
	Long:  "Encode input data using various encoding schemes. Supports base64, URL, hex, HTML entities, unicode, octal, binary, gzip, deflate.",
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
	Long:  "Decode input data using various encoding schemes.",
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

var smartDecodeInput string

var smartDecodeCmd = &cobra.Command{
	Use:   "smart-decode",
	Short: "Auto-detect and recursively decode input",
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
}
