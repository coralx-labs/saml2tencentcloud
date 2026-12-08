package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"time"
)

const stsEndpoint = "https://sts.tencentcloudapi.com/"

type assumeRoleRequest struct {
	Assertion    string `json:"SAMLAssertion"`
	PrincipalARN string `json:"PrincipalArn"`
	RoleARN      string `json:"RoleArn"`
	SessionName  string `json:"RoleSessionName"`
	Duration     int    `json:"DurationSeconds,omitempty"`
}

type credentials struct {
	SecretID    string    `json:"secretId"`
	SecretKey   string    `json:"secretKey"`
	Token       string    `json:"token"`
	Expiration  time.Time `json:"expiration"`
	ExpiredTime int64     `json:"expiredTime"`
}

type stsResponse struct {
	Response struct {
		Credentials struct {
			SecretID  string `json:"TmpSecretId"`
			SecretKey string `json:"TmpSecretKey"`
			Token     string `json:"Token"`
		}
		ExpiredTime int64
		RequestID   string `json:"RequestId"`
		Error       *struct{ Code string }
	}
}

type stsClient struct {
	endpoint string
	http     *http.Client
}

func newSTSClient(endpoint string) stsClient {
	return stsClient{endpoint, &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}
}

var diagnosticID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

func (c stsClient) assumeRole(ctx context.Context, region string, input assumeRoleRequest) (credentials, error) {
	body, err := json.Marshal(input)
	if err != nil {
		return credentials{}, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return credentials{}, err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "SKIP")
	request.Header.Set("X-TC-Action", "AssumeRoleWithSAML")
	request.Header.Set("X-TC-Version", "2018-08-13")
	request.Header.Set("X-TC-Region", region)
	request.Header.Set("X-TC-Timestamp", strconv.FormatInt(time.Now().Unix(), 10))

	res, err := c.http.Do(request)
	if err != nil {
		return credentials{}, fmt.Errorf("contact STS: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		return credentials{}, fmt.Errorf("STS returned a redirect (HTTP %d); assertion was not forwarded", res.StatusCode)
	}
	const maxResponse = 1 << 20
	data, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	if err != nil {
		return credentials{}, errors.New("could not read STS response")
	}
	var result stsResponse
	if len(data) > maxResponse || json.Unmarshal(data, &result) != nil {
		return credentials{}, fmt.Errorf("invalid STS response (HTTP %d)", res.StatusCode)
	}
	r := result.Response
	if r.Error != nil {
		code := "unknown error"
		if diagnosticID.MatchString(r.Error.Code) {
			code = r.Error.Code
		}
		if diagnosticID.MatchString(r.RequestID) {
			return credentials{}, fmt.Errorf("STS rejected the exchange: %s (request ID: %s)", code, r.RequestID)
		}
		return credentials{}, fmt.Errorf("STS rejected the exchange: %s", code)
	}
	if res.StatusCode != http.StatusOK {
		return credentials{}, fmt.Errorf("STS exchange failed (HTTP %d)", res.StatusCode)
	}
	if r.Credentials.SecretID == "" || r.Credentials.SecretKey == "" || r.Credentials.Token == "" || r.ExpiredTime <= time.Now().Unix() {
		return credentials{}, errors.New("STS returned incomplete or expired credentials")
	}
	return credentials{
		SecretID: r.Credentials.SecretID, SecretKey: r.Credentials.SecretKey, Token: r.Credentials.Token,
		Expiration: time.Unix(r.ExpiredTime, 0).UTC(), ExpiredTime: r.ExpiredTime,
	}, nil
}
