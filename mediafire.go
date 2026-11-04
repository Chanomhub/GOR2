package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"mime/multipart"
)

// ---------------------------------------------------------------------------
// MediaFire destination (mods/storage only).
//
// MediaFire no longer issues API keys, and the /api/ email+password endpoints
// are dead. The only flow proven working (OpenList driver, maintained through
// 2026) is: logged-in browser Cookie -> session token -> renew every <10min.
// Flow: get session token -> action token -> upload/check.php -> resumable
// units -> poll_upload.php -> get_links.php (direct download).
//
// ponytail: token state is process-global and units upload sequentially —
// fine for a single-instance server; parallelize units if MF becomes the
// bottleneck.
// ---------------------------------------------------------------------------

const (
	mfBase         = "https://www.mediafire.com"
	mfTokenMaxAge  = 7 * time.Minute // tokens expire ~10min; renew early
	mfPollInterval = 2 * time.Second
	mfPollMaxTries = 150 // ponytail: 5min poll cap; raise if big files queue longer
	mfUserAgent    = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Safari/537.36"
)

var (
	mfCookie    string // set in main() after .env load
	mfFolderKey string // optional target folder; empty = My Files root

	mfMu         sync.Mutex
	mfToken      string
	mfTokenAt    time.Time
	mfActionTok  string
	mfHTTPClient = &http.Client{Timeout: 10 * time.Minute}

	mfReSafeName = regexp.MustCompile(`[^a-zA-Z0-9.\-_]`)
)

type mfEnvelope struct {
	Response struct {
		Result          string `json:"result"`
		Error           int    `json:"error"`
		Message         string `json:"message"`
		SessionToken    string `json:"session_token"`
		ActionToken     string `json:"action_token"`
		HashExists      string `json:"hash_exists"`
		InAccount       string `json:"in_account"`
		ResumableUpload struct {
			NumberOfUnits string `json:"number_of_units"`
			UnitSize      string `json:"unit_size"`
			UploadKey     string `json:"upload_key"`
			Bitmap        struct {
				Words []string `json:"words"`
			} `json:"bitmap"`
		} `json:"resumable_upload"`
		Doupload struct {
			Status      int    `json:"status"`
			QuickKey    string `json:"quickkey"`
			Description string `json:"description"`
		} `json:"doupload"`
		FileInfo []struct {
			QuickKey string `json:"quickkey"`
		} `json:"file_info"`
		Links []struct {
			QuickKey       string `json:"quickkey"`
			DirectDownload string `json:"direct_download"`
		} `json:"links"`
	} `json:"response"`
}

func mfErr(e *mfEnvelope) error {
	if e.Response.Result == "Success" {
		return nil
	}
	return fmt.Errorf("MediaFire API error %d: %s", e.Response.Error, e.Response.Message)
}

// mfPostForm posts urlencoded form params and parses the standard envelope.
func mfPostForm(endpoint string, params map[string]string) (*mfEnvelope, error) {
	form := url.Values{}
	for k, v := range params {
		form.Set(k, v)
	}
	req, err := http.NewRequest(http.MethodPost, mfBase+endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", mfUserAgent)
	req.Header.Set("Origin", mfBase)
	req.Header.Set("Referer", mfBase+"/")
	if mfCookie != "" {
		req.Header.Set("Cookie", mfCookie)
	}
	resp, err := mfHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	var env mfEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, fmt.Errorf("MediaFire: cannot parse response (HTTP %d): %.200s", resp.StatusCode, string(body))
	}
	return &env, nil
}

// mfEnsureToken returns a live session token, renewing or re-minting from the
// cookie as needed. Safe for concurrent callers.
func mfEnsureToken(ctx context.Context) (string, error) {
	mfMu.Lock()
	defer mfMu.Unlock()

	if mfToken != "" && time.Since(mfTokenAt) < mfTokenMaxAge {
		return mfToken, nil
	}
	if mfToken != "" { // renew the still-current token
		env, err := mfPostForm("/user/renew_session_token.php", map[string]string{
			"session_token":   mfToken,
			"response_format": "json",
		})
		if err == nil && env.Response.Result == "Success" && env.Response.SessionToken != "" {
			mfToken = env.Response.SessionToken
			mfTokenAt = time.Now()
			return mfToken, nil
		}
		// renew failed (expired/revoked) -> fall through and mint from cookie
	}
	if mfCookie == "" {
		return "", errors.New("MediaFire is not configured (set MEDIAFIRE_COOKIE from a logged-in browser)")
	}
	env, err := mfPostForm("/application/get_session_token.php", map[string]string{
		"response_format": "json",
	})
	if err != nil {
		return "", err
	}
	if err := mfErr(env); err != nil {
		return "", fmt.Errorf("%w (MEDIAFIRE_COOKIE expired or invalid — re-copy it from your browser)", err)
	}
	if env.Response.SessionToken == "" {
		return "", errors.New("MediaFire returned an empty session token")
	}
	mfToken = env.Response.SessionToken
	mfTokenAt = time.Now()
	mfActionTok = "" // action tokens are scoped to the session
	return mfToken, nil
}

func mfActionToken(ctx context.Context) (string, error) {
	mfMu.Lock()
	defer mfMu.Unlock()
	if mfActionTok != "" {
		return mfActionTok, nil
	}
	mfMu.Unlock()
	tok, err := mfEnsureToken(ctx)
	mfMu.Lock()
	if err != nil {
		return "", err
	}
	env, err := mfPostForm("/user/get_action_token.php", map[string]string{
		"type":            "upload",
		"lifespan":        "1440",
		"session_token":   tok,
		"response_format": "json",
	})
	if err != nil {
		return "", err
	}
	if err := mfErr(env); err != nil {
		return "", err
	}
	mfActionTok = env.Response.ActionToken
	return mfActionTok, nil
}

func mfUnitUploaded(words []int, unitID int) bool {
	wordIdx, bitIdx := unitID/16, unitID%16
	if wordIdx >= len(words) {
		return false
	}
	return (words[wordIdx]>>bitIdx)&1 == 1
}

// uploadToMediaFire streams the spooled temp file to MediaFire and returns
// (quickkey, sanitized filename, direct download URL).
func uploadToMediaFire(ctx context.Context, f *os.File, filename string, fileSize int64, fileHash string) (string, string, string, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", "", "", err
	}
	safeName := mfReSafeName.ReplaceAllString(filename, "_")

	tok, err := mfEnsureToken(ctx)
	if err != nil {
		return "", "", "", err
	}
	atok, err := mfActionToken(ctx)
	if err != nil {
		return "", "", "", err
	}

	// 1. check.php — dedup + resumable upload plan.
	checkParams := map[string]string{
		"session_token":   atok,
		"filename":        safeName,
		"size":            strconv.FormatInt(fileSize, 10),
		"hash":            fileHash,
		"resumable":       "yes",
		"response_format": "json",
	}
	if mfFolderKey != "" {
		checkParams["folder_key"] = mfFolderKey
	}
	env, err := mfPostForm("/upload/check.php", checkParams)
	if err != nil {
		return "", "", "", err
	}
	if err := mfErr(env); err != nil {
		return "", "", "", err
	}

	// Server-side dedup: file already in this account -> reuse it.
	if env.Response.HashExists == "yes" && env.Response.InAccount == "yes" {
		dupe, err := mfPostForm("/file/get_info.php", map[string]string{
			"session_token":   tok,
			"hash":            fileHash,
			"response_format": "json",
		})
		if err == nil && dupe.Response.Result == "Success" && len(dupe.Response.FileInfo) > 0 {
			qk := dupe.Response.FileInfo[0].QuickKey
			direct, _ := mfDirectLink(ctx, tok, qk)
			if direct == "" {
				direct = mfFilePage(qk, safeName)
			}
			return qk, safeName, direct, nil
		}
	}

	ru := env.Response.ResumableUpload
	unitSize, _ := strconv.ParseInt(ru.UnitSize, 10, 64)
	numUnits, _ := strconv.Atoi(ru.NumberOfUnits)
	uploadKey := ru.UploadKey
	if unitSize <= 0 || numUnits <= 0 || uploadKey == "" {
		return "", "", "", errors.New("MediaFire check.php returned no usable upload plan")
	}
	words := make([]int, len(ru.Bitmap.Words))
	for i, w := range ru.Bitmap.Words {
		words[i], _ = strconv.Atoi(w)
	}

	// 2. Resumable units.
	for unitID := 0; unitID < numUnits; unitID++ {
		if err := ctx.Err(); err != nil {
			return "", "", "", err
		}
		if mfUnitUploaded(words, unitID) {
			continue
		}
		tok, err = mfEnsureToken(ctx) // keeps the token alive across long uploads
		if err != nil {
			return "", "", "", err
		}
		atok, err = mfActionToken(ctx)
		if err != nil {
			return "", "", "", err
		}
		start := int64(unitID) * unitSize
		size := unitSize
		if start+size > fileSize {
			size = fileSize - start
		}
		unit := make([]byte, size)
		if _, err := f.ReadAt(unit, start); err != nil {
			return "", "", "", err
		}
		uploadKey, err = mfUploadUnit(ctx, uploadKey, unit, unitID, safeName, fileHash, fileSize, tok, atok)
		if err != nil {
			return "", "", "", err
		}
	}

	// 3. Poll until processing finishes (status 99 = success).
	var quickkey string
	for i := 0; i < mfPollMaxTries; i++ {
		time.Sleep(mfPollInterval)
		env, err := mfPostForm("/upload/poll_upload.php", map[string]string{
			"key":             uploadKey,
			"session_token":   tok,
			"response_format": "json",
		})
		if err != nil {
			return "", "", "", err
		}
		if err := mfErr(env); err != nil {
			return "", "", "", err
		}
		switch st := env.Response.Doupload.Status; {
		case st == 99:
			quickkey = env.Response.Doupload.QuickKey
		case st >= 96:
			return "", "", "", fmt.Errorf("MediaFire processing failed (status %d): %s",
				st, env.Response.Doupload.Description)
		}
		if quickkey != "" {
			break
		}
	}
	if quickkey == "" {
		return "", "", "", errors.New("MediaFire poll timed out")
	}

	// 4. Direct download link (landing page URL is constructible).
	direct, _ := mfDirectLink(ctx, tok, quickkey)
	if direct == "" {
		direct = mfFilePage(quickkey, safeName)
	}
	return quickkey, safeName, direct, nil
}

func mfFilePage(quickkey, filename string) string {
	return fmt.Sprintf("https://www.mediafire.com/file/%s/%s", quickkey, url.PathEscape(filename))
}

func mfDirectLink(ctx context.Context, sessionToken, quickkey string) (string, error) {
	env, err := mfPostForm("/file/get_links.php", map[string]string{
		"session_token":   sessionToken,
		"quick_key":       quickkey,
		"link_type":       "direct_download",
		"response_format": "json",
	})
	if err != nil {
		return "", err
	}
	if err := mfErr(env); err != nil {
		return "", err
	}
	if len(env.Response.Links) == 0 {
		return "", errors.New("no MediaFire links returned")
	}
	return env.Response.Links[0].DirectDownload, nil
}

// mfUploadUnit pushes one chunk and returns the (possibly refreshed) upload key.
func mfUploadUnit(ctx context.Context, uploadKey string, unit []byte, unitID int, filename, fileHash string, fileSize int64, sessionToken, actionToken string) (string, error) {
	q := url.Values{}
	q.Set("session_token", actionToken)
	q.Set("key", uploadKey)
	q.Set("response_format", "json")
	if mfFolderKey != "" {
		q.Set("folder_key", mfFolderKey)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, mfBase+"/upload/resumable.php?"+q.Encode(), bytes.NewReader(unit))
	if err != nil {
		return "", err
	}
	unitHash := sha256HexBytes(unit)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("User-Agent", mfUserAgent)
	req.Header.Set("x-filehash", fileHash)
	req.Header.Set("x-filesize", strconv.FormatInt(fileSize, 10))
	req.Header.Set("x-unit-id", strconv.Itoa(unitID))
	req.Header.Set("x-unit-size", strconv.FormatInt(int64(len(unit)), 10))
	req.Header.Set("x-unit-hash", unitHash)
	req.Header.Set("x-filename", filename)

	resp, err := mfHTTPClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	var env mfEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		return "", fmt.Errorf("MediaFire unit upload: cannot parse response (HTTP %d): %.200s", resp.StatusCode, string(body))
	}
	if err := mfErr(&env); err != nil {
		return "", err
	}
	if env.Response.Doupload.Status != 0 && env.Response.Doupload.Status != 99 && env.Response.Result != "Success" {
		return "", fmt.Errorf("MediaFire unit %d upload failed (status %d)", unitID, env.Response.Doupload.Status)
	}
	if key := env.Response.Doupload.QuickKey; key != "" { // single-unit files echo the quickkey
		return uploadKey, nil
	}
	// resumable.php returns the running upload key in doupload.key — captured
	// via the raw envelope below.
	var raw struct {
		Response struct {
			Doupload struct {
				Key string `json:"key"`
			} `json:"doupload"`
		} `json:"response"`
	}
	_ = json.Unmarshal(body, &raw)
	if raw.Response.Doupload.Key != "" {
		return raw.Response.Doupload.Key, nil
	}
	return uploadKey, nil
}

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// respondMediaFireUpload is the ?dest=mediafire branch of uploadHandler:
// everything (auth, sniffing, mod/storage gating, size limits, hashing,
// spooling) has already run — only the storage step differs.
func respondMediaFireUpload(c *gin.Context, ctx context.Context, tmpFile *os.File, header *multipart.FileHeader, hashStr string) {
	quickkey, safeName, direct, err := uploadToMediaFire(ctx, tmpFile, header.Filename, header.Size, hashStr)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("MediaFire upload failed: %v", err)})
		return
	}

	// Best-effort DB registration so the asset library still knows the file.
	regBucket := string(BucketType(c.Query("bucket")))
	if regBucket == "" {
		regBucket = "storage"
	}
	fileExt := strings.TrimPrefix(filepath.Ext(header.Filename), ".")
	if regErr := registerAssetInBackend(ctx, c.GetHeader("Authorization"), quickkey, direct, regBucket, "", fileExt, header.Size, hashStr); regErr != nil {
		log.Printf("[WARN] MediaFire asset registration failed for %s: %v", quickkey, regErr)
	}

	c.JSON(http.StatusOK, gin.H{
		"message":         "File uploaded to MediaFire successfully",
		"dest":            "mediafire",
		"url":             quickkey,
		"full_url":        direct,
		"landing_page":    mfFilePage(quickkey, safeName),
		"filename":        header.Filename,
		"extension":       fileExt,
		"file_size_bytes": header.Size,
		"checksum":        hashStr,
	})
}
