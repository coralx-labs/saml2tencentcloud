package main

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"io"
	"os"
)

const maxAssertionSize = 1 << 20

func readAssertion(path string, stdin io.Reader) (string, error) {
	source := stdin
	if path != "-" {
		file, err := os.Open(path)
		if err != nil {
			return "", errors.New("could not open SAML input file")
		}
		defer file.Close()
		source = file
	}
	data, err := io.ReadAll(io.LimitReader(source, maxAssertionSize+1))
	if err != nil {
		return "", errors.New("could not read SAML input")
	}
	if len(data) > maxAssertionSize {
		return "", errors.New("SAML input exceeds 1 MiB")
	}
	text := bytes.TrimSpace(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")))
	if len(text) == 0 {
		return "", errors.New("SAML input is empty")
	}

	xmlData := data
	if text[0] != '<' {
		xmlData, err = base64.StdEncoding.DecodeString(string(text))
		if err != nil {
			xmlData, err = base64.RawStdEncoding.DecodeString(string(text))
			if err != nil {
				return "", errors.New("SAML input must be raw XML or standard base64")
			}
		}
	}
	if !hasSAMLRoot(xmlData) {
		return "", errors.New("SAML input must contain a SAML 2.0 Response or Assertion")
	}
	// Verify the envelope without reserializing the signed XML.
	return base64.StdEncoding.EncodeToString(xmlData), nil
}

func hasSAMLRoot(data []byte) bool {
	decoder := xml.NewDecoder(bytes.NewReader(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))))
	for {
		token, err := decoder.Token()
		if err != nil {
			return false
		}
		if start, ok := token.(xml.StartElement); ok {
			return start.Name == (xml.Name{Space: "urn:oasis:names:tc:SAML:2.0:protocol", Local: "Response"}) ||
				start.Name == (xml.Name{Space: "urn:oasis:names:tc:SAML:2.0:assertion", Local: "Assertion"})
		}
	}
}
