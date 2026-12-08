package main

import (
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

const camRoleClaim = "https://cloud.tencent.com/SAML/Attributes/Role"

var camARN = regexp.MustCompile(`^qcs::cam::uin/([0-9]+):(roleName|saml-provider)/[A-Za-z0-9_.@+=-]+$`)

type camRole struct{ roleARN, principalARN string }

type samlClaims struct {
	Statements []struct {
		Attributes []struct {
			Name   string   `xml:"Name,attr"`
			Values []string `xml:"urn:oasis:names:tc:SAML:2.0:assertion AttributeValue"`
		} `xml:"urn:oasis:names:tc:SAML:2.0:assertion Attribute"`
	} `xml:"urn:oasis:names:tc:SAML:2.0:assertion AttributeStatement"`
}

func discoverCAMRoles(assertion string) ([]camRole, error) {
	raw, err := base64.StdEncoding.DecodeString(assertion)
	if err != nil {
		return nil, errors.New("could not decode the SAML response for CAM role discovery")
	}
	var document struct {
		XMLName    xml.Name
		Assertions []samlClaims `xml:"urn:oasis:names:tc:SAML:2.0:assertion Assertion"`
		samlClaims
	}
	if err := xml.Unmarshal(raw, &document); err != nil {
		return nil, errors.New("could not read CAM role claims in the SAML response")
	}
	var claims samlClaims
	switch document.XMLName {
	case xml.Name{Space: "urn:oasis:names:tc:SAML:2.0:protocol", Local: "Response"}:
		if len(document.Assertions) != 1 {
			return nil, errors.New("CAM role discovery requires one readable SAML assertion; use --saml-file with explicit role settings if needed")
		}
		claims = document.Assertions[0]
	case xml.Name{Space: "urn:oasis:names:tc:SAML:2.0:assertion", Local: "Assertion"}:
		claims = document.samlClaims
	default:
		return nil, errors.New("unexpected SAML document for CAM role discovery")
	}
	var roles []camRole
	seen := make(map[camRole]bool)
	for _, statement := range claims.Statements {
		for _, attribute := range statement.Attributes {
			if attribute.Name != camRoleClaim {
				continue
			}
			for _, value := range attribute.Values {
				entries, err := parseCAMRoles(value)
				if err != nil {
					return nil, err
				}
				for _, entry := range entries {
					if !seen[entry] {
						seen[entry] = true
						roles = append(roles, entry)
					}
				}
			}
		}
	}
	if len(roles) == 0 {
		return nil, errors.New("no Tencent Cloud CAM roles in the SAML response; check your IdP app's Role claim and assignments")
	}
	return roles, nil
}

func parseCAMRoles(value string) ([]camRole, error) {
	type entry struct {
		arn, account, provider string
	}
	var entries []entry
	providers := make(map[string]map[string]bool)
	for _, group := range strings.Split(value, ";") {
		if strings.TrimSpace(group) == "" {
			continue
		}
		var groupRoles []entry
		var groupProvider string
		var providerAccount string
		for _, field := range strings.Split(group, ",") {
			arn := strings.TrimSpace(field)
			parts := camARN.FindStringSubmatch(arn)
			if parts == nil {
				return nil, errors.New("invalid ARN in Tencent Cloud CAM Role claim")
			}
			if parts[2] == "roleName" {
				groupRoles = append(groupRoles, entry{arn: arn, account: parts[1]})
				continue
			}
			if groupProvider != "" && groupProvider != arn {
				return nil, errors.New("ambiguous SAML provider in Tencent Cloud CAM Role claim")
			}
			groupProvider, providerAccount = arn, parts[1]
			if providers[providerAccount] == nil {
				providers[providerAccount] = make(map[string]bool)
			}
			providers[providerAccount][arn] = true
		}
		for _, role := range groupRoles {
			if groupProvider != "" {
				if role.account != providerAccount {
					return nil, errors.New("CAM role and SAML provider belong to different accounts in the Role claim")
				}
				role.provider = groupProvider
			}
			entries = append(entries, role)
		}
	}
	var roles []camRole
	for _, role := range entries {
		if role.provider == "" {
			// Tencent's role list can share one provider across semicolon-separated roles.
			accountProviders := providers[role.account]
			if len(accountProviders) != 1 {
				return nil, errors.New("a CAM role in the SAML response has no unambiguous SAML provider")
			}
			for provider := range accountProviders {
				role.provider = provider
			}
		}
		roles = append(roles, camRole{role.arn, role.provider})
	}
	return roles, nil
}

func selectCAMRole(roles []camRole, roleARN, principalARN string, input io.Reader, output io.Writer) (camRole, error) {
	var matches []camRole
	for _, entry := range roles {
		if (roleARN == "" || roleARN == entry.roleARN) && (principalARN == "" || principalARN == entry.principalARN) {
			matches = append(matches, entry)
		}
	}
	switch len(matches) {
	case 0:
		return camRole{}, errors.New("no CAM role in the SAML response matches the configured role or SAML provider")
	case 1:
		return matches[0], nil
	}
	if input == nil {
		return camRole{}, errors.New("multiple CAM roles match; use --role-arn (and --principal-arn if needed) or an interactive terminal")
	}
	fmt.Fprintln(output, "Available Tencent Cloud CAM roles:")
	for i, match := range matches {
		fmt.Fprintf(output, "  %d) %s  [%s]\n", i+1, match.roleARN, match.principalARN)
	}
	fmt.Fprint(output, "Select a role by number: ")
	var choice int
	if _, err := fmt.Fscan(input, &choice); err != nil || choice < 1 || choice > len(matches) {
		return camRole{}, errors.New("invalid CAM role selection")
	}
	return matches[choice-1], nil
}
