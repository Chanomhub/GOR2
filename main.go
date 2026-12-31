package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/feature/s3/manager"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	"github.com/gabriel-vasile/mimetype"
	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/joho/godotenv"
	_ "golang.org/x/image/webp"
)

// ---------------------------------------------------------------------------
// Bucket types
// ---------------------------------------------------------------------------

type BucketType string

const (
	BucketImages  BucketType = ""        // default bucket, images/media -> cdn.chanomhub.com
	BucketStorage BucketType = "storage" // game files -> storage.chanomhub.com
	BucketFonts   BucketType = "fonts"   // fonts -> fonts.chanomhub.com
	BucketMods    BucketType = "mods"    // mod files -> mods.chanomhub.com or storage.chanomhub.com/mods
)

const (
	maxFileSize          = 10 * 1024 * 1024   // 10 MB for images
	maxVideoSize         = 500 * 1024 * 1024  // 500 MB for videos
	maxStorageSizeNonDev = 1000 * 1024 * 1024 // 1 GB for non-dev game storage
	maxStorageSizeDev    = 5000 * 1024 * 1024 // 5 GB for verified dev game storage
	maxFontSize          = 20 * 1024 * 1024   // 20 MB for fonts
	maxModSizeDefault    = 2000 * 1024 * 1024 // 2 GB for standard mod uploads
	maxModSizeDev        = 5000 * 1024 * 1024 // 5 GB for verified creator mod uploads

	sniffLen      = 3072             // bytes read from the start of the upload for type sniffing
	s3PartSize    = 10 * 1024 * 1024 // 10 MB multipart chunks to R2
	s3Concurrency = 3
)

var (
	// jwtSecret is required for security
	jwtSecret = getEnv("JWT_SECRET", "")

	// --- Domain Mapping Documentation ---
	// r2PublicURL (Images/Media)       -> cdn.chanomhub.com
	// r2StoragePublicURL (Game Files)  -> storage.chanomhub.com
	// r2VideoPublicURL (Videos)        -> videos.chanomhub.com
	// r2FontsPublicURL (Fonts)         -> fonts.chanomhub.com
	// r2ModsPublicURL (Mods)           -> mods.chanomhub.com (or falls back to storage.chanomhub.com)
	// ------------------------------------

	r2AccountID       = getEnv("R2_ACCOUNT_ID", "")
	r2AccessKeyID     = getEnv("R2_ACCESS_KEY_ID", "")
	r2SecretAccessKey = getEnv("R2_SECRET_ACCESS_KEY", "")
	r2BucketName      = getEnv("R2_BUCKET_NAME", "")
	r2PublicURL       = getEnv("R2_PUBLIC_URL", "")

	r2StorageBucketName = getEnv("R2_STORAGE_BUCKET_NAME", "")
	r2StoragePublicURL  = getEnv("R2_STORAGE_PUBLIC_URL", "")

	r2VideoBucketName = getEnv("R2_VIDEO_BUCKET_NAME", "")
	r2VideoPublicURL  = getEnv("R2_VIDEO_PUBLIC_URL", "")

	r2FontsBucketName = getEnv("R2_FONTS_BUCKET_NAME", "")
	r2FontsPublicURL  = getEnv("R2_FONTS_PUBLIC_URL", "")

	r2ModsBucketName = getEnv("R2_MODS_BUCKET_NAME", "")
	r2ModsPublicURL  = getEnv("R2_MODS_PUBLIC_URL", "")

	s3Client      *s3.Client
	s3Uploader    *manager.Uploader
	backendAPIURL = getEnv("BACKEND_API_URL", "http://localhost:3000")

	genericSlugs = map[string]bool{
		"misc": true, "unknown": true, "pending": true, "unnamed-game": true,
	}
)

// ---------------------------------------------------------------------------
// S3 / R2 config resolution
// ---------------------------------------------------------------------------

type S3Config struct {
	Client    *s3.Client
	Bucket    string
	PublicURL string
}

func getS3Config(targetBucketType BucketType, isVideo bool) (*S3Config, error) {
	switch targetBucketType {
	case BucketFonts:
		if r2FontsBucketName == "" {
			return nil, errors.New("fonts bucket is not configured")
		}
		return &S3Config{Client: s3Client, Bucket: r2FontsBucketName, PublicURL: r2FontsPublicURL}, nil

	case BucketStorage:
		if r2StorageBucketName == "" {
			return nil, errors.New("storage bucket is not configured")
		}
		return &S3Config{Client: s3Client, Bucket: r2StorageBucketName, PublicURL: r2StoragePublicURL}, nil

	case BucketMods:
		bucket := r2ModsBucketName
		pubURL := r2ModsPublicURL
		if bucket == "" {
			bucket = r2StorageBucketName
			pubURL = r2StoragePublicURL
		}
		if bucket == "" {
			return nil, errors.New("mods bucket is not configured (set R2_MODS_BUCKET_NAME or R2_STORAGE_BUCKET_NAME)")
		}
		return &S3Config{Client: s3Client, Bucket: bucket, PublicURL: pubURL}, nil

	default:
		if isVideo {
			if r2VideoBucketName == "" {
				return nil, errors.New("video upload service is not configured")
			}
			return &S3Config{Client: s3Client, Bucket: r2VideoBucketName, PublicURL: r2VideoPublicURL}, nil
		}
		return &S3Config{Client: s3Client, Bucket: r2BucketName, PublicURL: r2PublicURL}, nil
	}
}

func isAllowedModExtension(filename string) bool {
	lower := strings.ToLower(filename)
	if strings.HasSuffix(lower, ".tar.gz") {
		return true
	}
	ext := filepath.Ext(lower)
	allowed := map[string]bool{
		".zip":    true,
		".rar":    true,
		".7z":     true,
		".tar":    true,
		".lpack":  true,
		".jar":    true,
		".pak":    true,
		".json":   true,
		".modpak": true,
	}
	return allowed[ext]
}

func isGenericSlug(slug string) bool {
	return genericSlugs[strings.ToLower(slug)]
}

var activeContentExts = map[string]bool{
	".html": true, ".htm": true, ".xhtml": true, ".svg": true, ".svgz": true,
	".js": true, ".mjs": true, ".php": true, ".xml": true, ".swf": true,
}

var mediaExts = map[string]bool{
	".jpg": true, ".jpeg": true, ".png": true, ".gif": true, ".webp": true,
	".avif": true, ".mp4": true, ".webm": true, ".mov": true, ".avi": true,
	".mkv": true,
}

var fontExts = map[string]bool{
	".ttf": true, ".otf": true, ".woff": true, ".woff2": true,
}

// validateMultipartUploadMeta derives the stored Content-Type from the file
// extension and rejects active content, matching the direct /upload gates.
func validateMultipartUploadMeta(bucketType BucketType, filename string) (string, error) {
	lower := strings.ToLower(filename)
	ext := filepath.Ext(lower)
	if activeContentExts[ext] {
		return "", errors.New("invalid file type: active content is not allowed")
	}
	switch bucketType {
	case BucketFonts:
		if !fontExts[ext] {
			return "", errors.New("invalid file extension for fonts")
		}
	case BucketMods:
		if !isAllowedModExtension(lower) {
			return "", errors.New("invalid file extension for mods")
		}
	case BucketStorage:
		// arbitrary data files; active content already rejected above
	default: // images/video bucket
		if !mediaExts[ext] {
			return "", errors.New("invalid file extension. Only images and videos are allowed.")
		}
	}
	return getContentType(ext), nil
}

func isFontMagic(head []byte) bool {
	if len(head) < 4 {
		return false
	}
	switch string(head[:4]) {
	case "\x00\x01\x00\x00", "OTTO", "true", "ttcf", "wOFF", "wOF2":
		return true
	}
	return false
}

// validateMultipartContent checks the first bytes of the upload against the
// extension in its object key (the bucket query param is caller-supplied).
func validateMultipartContent(key string, data []byte) error {
	ext := strings.ToLower(filepath.Ext(key))
	if activeContentExts[ext] {
		return errors.New("invalid file type: active content is not allowed")
	}
	head := data
	if len(head) > sniffLen {
		head = head[:sniffLen]
	}
	if len(head) == 0 {
		return errors.New("empty upload")
	}
	if err := checkFontSecurity(head); err != nil {
		return err
	}
	switch {
	case fontExts[ext]:
		if !isFontMagic(head) {
			return errors.New("content does not match a font file")
		}
	case mediaExts[ext]:
		detected := mimetype.Detect(head).String()
		if !strings.HasPrefix(detected, "image/") && !strings.HasPrefix(detected, "video/") {
			return errors.New("content does not match an image or video file")
		}
	}
	return nil
}

func generateObjectKey(pathPrefix, gameSlug, fileName, shortHash string) string {
	now := time.Now()
	year := now.Year()
	month := int(now.Month())

	prefix := ""
	if pathPrefix != "" {
		// Prevent path traversal by cleaning and rejecting '..' components
		clean := filepath.ToSlash(filepath.Clean(pathPrefix))
		clean = strings.Trim(clean, "/")
		if clean != "." && !strings.HasPrefix(clean, "..") && !strings.Contains(clean, "/../") {
			rePath := regexp.MustCompile(`[^a-zA-Z0-9.\-_/]`)
			prefix = rePath.ReplaceAllString(clean, "_")
		}
	}

	reSafe := regexp.MustCompile(`[^a-zA-Z0-9.\-_]`)
	safeName := reSafe.ReplaceAllString(filepath.Base(fileName), "_")

	// Final Structure: [prefix/][game-slug/]year/month/[hash/]safe_name
	var parts []string

	if prefix != "" {
		parts = append(parts, prefix)
	}
	if gameSlug != "" && !isGenericSlug(gameSlug) {
		safeSlug := reSafe.ReplaceAllString(gameSlug, "_")
		parts = append(parts, safeSlug)
	}
	parts = append(parts, fmt.Sprintf("%d/%02d", year, month))
	if shortHash != "" {
		parts = append(parts, shortHash)
	} else {
		parts = append(parts, fmt.Sprintf("%d", time.Now().UnixNano()))
	}
	parts = append(parts, safeName)

	return strings.Join(parts, "/")
}

// ---------------------------------------------------------------------------
// R2 client setup
// ---------------------------------------------------------------------------

func NewR2Client() (*s3.Client, error) {
	r2Resolver := aws.EndpointResolverWithOptionsFunc(func(service, region string, options ...interface{}) (aws.Endpoint, error) {
		return aws.Endpoint{
			URL: fmt.Sprintf("https://%s.r2.cloudflarestorage.com", r2AccountID),
		}, nil
	})

	cfg, err := config.LoadDefaultConfig(context.Background(),
		config.WithEndpointResolverWithOptions(r2Resolver),
		config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(r2AccessKeyID, r2SecretAccessKey, "")),
		config.WithRegion("auto"),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to load AWS config: %w", err)
	}

	return s3.NewFromConfig(cfg), nil
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

func main() {
	if err := godotenv.Load(); err != nil {
		log.Println("No .env file found, using environment variables")
	}

	// Re-evaluate after loading .env
	jwtSecret = getEnv("JWT_SECRET", "")
	r2AccountID = getEnv("R2_ACCOUNT_ID", "")
	r2AccessKeyID = getEnv("R2_ACCESS_KEY_ID", "")
	r2SecretAccessKey = getEnv("R2_SECRET_ACCESS_KEY", "")
	r2BucketName = getEnv("R2_BUCKET_NAME", "")
	r2PublicURL = getEnv("R2_PUBLIC_URL", "")

	r2StorageBucketName = getEnv("R2_STORAGE_BUCKET_NAME", "")
	r2StoragePublicURL = getEnv("R2_STORAGE_PUBLIC_URL", "")

	r2VideoBucketName = getEnv("R2_VIDEO_BUCKET_NAME", "")
	r2VideoPublicURL = getEnv("R2_VIDEO_PUBLIC_URL", "")
	r2FontsBucketName = getEnv("R2_FONTS_BUCKET_NAME", "")
	r2FontsPublicURL = getEnv("R2_FONTS_PUBLIC_URL", "")
	r2ModsBucketName = getEnv("R2_MODS_BUCKET_NAME", "")
	r2ModsPublicURL = getEnv("R2_MODS_PUBLIC_URL", "")
	mfCookie = getEnv("MEDIAFIRE_COOKIE", "")
	mfFolderKey = getEnv("MEDIAFIRE_FOLDER_KEY", "")
	backendAPIURL = getEnv("BACKEND_API_URL", "http://localhost:3000")

	if r2AccountID == "" || r2AccessKeyID == "" || r2SecretAccessKey == "" || r2BucketName == "" || r2PublicURL == "" {
		log.Fatal("Missing required environment variables for R2")
	}
	if jwtSecret == "" {
		log.Fatal("JWT_SECRET is required for security")
	}
	if r2VideoBucketName == "" || r2VideoPublicURL == "" {
		log.Println("Warning: Missing required environment variables for R2 Video. Video uploads will not work.")
	}

	client, err := NewR2Client()
	if err != nil {
		log.Fatalf("Failed to create R2 client: %v", err)
	}
	s3Client = client
	s3Uploader = manager.NewUploader(s3Client, func(u *manager.Uploader) {
		u.PartSize = s3PartSize
		u.Concurrency = s3Concurrency
	})

	router := gin.Default()

	corsCfg := cors.DefaultConfig()
	corsCfg.AllowOrigins = []string{
		"http://localhost:3000",
		"http://localhost:3001",
		"https://chanomhub.com",
		"https://www.chanomhub.com",
	}
	corsCfg.AllowMethods = []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"}
	corsCfg.AllowHeaders = []string{"Origin", "Content-Type", "Accept", "Authorization"}
	corsCfg.AllowCredentials = true
	router.Use(cors.New(corsCfg))

	router.GET("/health", healthCheckHandler)

	authorized := router.Group("/")
	authorized.Use(JWTMiddleware())
	{
		authorized.POST("/upload", uploadHandler)
		authorized.POST("/upload/initiate", initiateMultipartUploadHandler)
		authorized.POST("/upload/part", uploadPartHandler)
		authorized.POST("/upload/complete", completeMultipartUploadHandler)
		authorized.POST("/upload/abort", abortMultipartUploadHandler)
		authorized.DELETE("/delete", deleteHandler)
	}

	log.Println("Server started at http://localhost:8080")
	if err := router.Run(":8080"); err != nil {
		log.Fatalf("Failed to run server: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Auth
// ---------------------------------------------------------------------------

func JWTMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		authHeader := c.GetHeader("Authorization")
		if authHeader == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "Authorization header is required"})
			return
		}

		// NOTE: some upstream callers occasionally double-wrap this header
		// (e.g. "Bearer Authorization: Bearer eyJ..."). Ideally this gets fixed
		// at the source (the backend forwarding the header). Until then, this
		// loop normalizes it defensively.
		authHeader = strings.TrimSpace(authHeader)
		for {
			switch {
			case strings.HasPrefix(authHeader, "Bearer "):
				authHeader = strings.TrimPrefix(authHeader, "Bearer ")
			case strings.HasPrefix(authHeader, "Authorization: "):
				authHeader = strings.TrimPrefix(authHeader, "Authorization: ")
			default:
				goto done
			}
			authHeader = strings.TrimSpace(authHeader)
		}
	done:
		authHeader = "Bearer " + authHeader

		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) != 2 || parts[0] != "Bearer" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "Authorization header must be in 'Bearer {token}' format"})
			return
		}

		tokenString := parts[1]
		token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
			if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
				return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
			}
			return []byte(jwtSecret), nil
		})

		if err != nil || !token.Valid {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "Invalid or expired token"})
			return
		}

		if claims, ok := token.Claims.(jwt.MapClaims); ok {
			c.Set("user_id", claims["sub"])
			c.Set("username", claims["username"])

			isDev := false
			if val, ok := claims["is_developer"]; ok {
				if b, isBool := val.(bool); isBool {
					isDev = b
				}
			} else if val, ok := claims["isDeveloper"]; ok {
				if b, isBool := val.(bool); isBool {
					isDev = b
				}
			} else if val, ok := claims["is_dev"]; ok {
				if b, isBool := val.(bool); isBool {
					isDev = b
				}
			}

			if !isDev {
				if rolesVal, ok := claims["roles"]; ok {
					if rolesList, ok := rolesVal.([]interface{}); ok {
						for _, r := range rolesList {
							if rMap, ok := r.(map[string]interface{}); ok {
								if roleName, ok := rMap["name"].(string); ok {
									upperRole := strings.ToUpper(roleName)
									if upperRole == "DEVELOPER" || upperRole == "ADMIN" || upperRole == "SUPERADMIN" || upperRole == "SUPER_ADMIN" {
										isDev = true
										break
									}
								}
							}
						}
					}
				}
			}

			c.Set("is_developer", isDev)
		}

		c.Next()
	}
}

func healthCheckHandler(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"status": "ok"})
}

// ---------------------------------------------------------------------------
// Upload (single streaming handler, no client-driven chunking)
// ---------------------------------------------------------------------------
//
// Large files are spooled to a temp file on disk (not buffered fully in
// memory) while computing the sha256 hash for dedup, then handed to
// s3manager.Uploader, which performs its own multipart upload to R2 with
// bounded memory usage (s3PartSize per part, s3Concurrency parts in flight).

func uploadHandler(c *gin.Context) {
	ctx := c.Request.Context()

	targetBucketType := BucketType(c.Query("bucket"))
	pathPrefix := c.Query("path")
	gameSlug := c.Query("game")

	file, header, err := c.Request.FormFile("image")
	if err != nil {
		file, header, err = c.Request.FormFile("file")
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "File is required (use key 'image' or 'file')"})
			return
		}
	}
	defer file.Close()

	if targetBucketType == BucketStorage {
		if gameSlug == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "game slug is required for storage bucket"})
			return
		}
		if isGenericSlug(gameSlug) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "generic game slugs are not allowed for storage bucket"})
			return
		}
	}

	// 1. Sniff the first bytes to classify the file type before touching disk.
	head := make([]byte, sniffLen)
	n, readErr := io.ReadFull(file, head)
	if readErr != nil && readErr != io.ErrUnexpectedEOF && readErr != io.EOF {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to read file header"})
		return
	}
	head = head[:n]
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to reset file pointer"})
		return
	}

	mtype := mimetype.Detect(head)
	contentType := mtype.String()
	isImage := strings.HasPrefix(contentType, "image/")
	isVideo := strings.HasPrefix(contentType, "video/")

	if targetBucketType != BucketStorage && targetBucketType != BucketFonts && targetBucketType != BucketMods {
		if !isImage && !isVideo {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid file type. Only images and videos are allowed."})
			return
		}
	}

	if targetBucketType == BucketMods {
		if !isAllowedModExtension(header.Filename) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid file extension for mods. Allowed extensions: .zip, .rar, .7z, .tar.gz, .lpack, .jar, .pak, .modpak"})
			return
		}
	}

	// 2. Enforce size limit based on classification, using the already-known
	// multipart size (no need to read the whole body first).
	isDev := false
	if val, exists := c.Get("is_developer"); exists {
		if b, ok := val.(bool); ok {
			isDev = b
		}
	}

	limit := maxFileSize
	switch {
	case targetBucketType == BucketStorage:
		if isDev {
			limit = maxStorageSizeDev
		} else {
			limit = maxStorageSizeNonDev
		}
	case targetBucketType == BucketMods:
		if isDev {
			limit = maxModSizeDev
		} else {
			limit = maxModSizeDefault
		}
	case targetBucketType == BucketFonts:
		limit = maxFontSize
	case isVideo:
		limit = maxVideoSize
	}
	if header.Size > int64(limit) {
		limitInGB := float64(limit) / (1024 * 1024 * 1024)
		if limitInGB >= 1.0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("File size exceeds the limit of %.0f GB", limitInGB)})
		} else {
			c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("File size exceeds the limit of %d MB", limit/1024/1024)})
		}
		return
	}

	// 3. Security checks that only need the sniffed head bytes.
	if targetBucketType == BucketFonts {
		if err := checkFontSecurity(head); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
	}

	// 4. Spool to a temp file while hashing, instead of buffering in memory.
	tmpFile, err := os.CreateTemp("", "upload-*.tmp")
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create temp file"})
		return
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)
	defer tmpFile.Close()

	hasher := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmpFile, hasher), file); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to spool file to disk"})
		return
	}
	hashStr := hex.EncodeToString(hasher.Sum(nil))

	// 4b. Optional MediaFire destination (?dest=mediafire) — mods/storage only.
	dest := c.Query("dest")
	if dest == "mediafire" {
		if targetBucketType != BucketMods && targetBucketType != BucketStorage {
			c.JSON(http.StatusBadRequest, gin.H{"error": "dest=mediafire is only supported for bucket=mods or bucket=storage"})
			return
		}
		respondMediaFireUpload(c, ctx, tmpFile, header, hashStr)
		return
	}

	// 5. Image content validation (decode, not just header sniff) for non-storage buckets.
	if targetBucketType != BucketStorage && targetBucketType != BucketFonts && targetBucketType != BucketMods && isImage {
		if _, err := tmpFile.Seek(0, io.SeekStart); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to seek temp file"})
			return
		}
		if _, _, err := image.DecodeConfig(tmpFile); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid image file: not a valid image or format is corrupted"})
			return
		}
	}
	if _, err := tmpFile.Seek(0, io.SeekStart); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to seek temp file"})
		return
	}

	if contentType == "" || contentType == "application/octet-stream" {
		contentType = getContentType(strings.ToLower(filepath.Ext(header.Filename)))
	}

	// 6. Build the object key.
	var objectKey string
	if targetBucketType == BucketFonts {
		if pathPrefix == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "path prefix (engine/version/lang/slug) is required for fonts bucket"})
			return
		}
		cleanPrefix := filepath.ToSlash(filepath.Clean(pathPrefix))
		cleanPrefix = strings.Trim(cleanPrefix, "/")
		if cleanPrefix == "." || strings.HasPrefix(cleanPrefix, "..") || strings.Contains(cleanPrefix, "/../") {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid path prefix (path traversal detected)"})
			return
		}
		re := regexp.MustCompile(`[^a-zA-Z0-9.\-_/]`)
		safePrefix := re.ReplaceAllString(cleanPrefix, "_")
		reFile := regexp.MustCompile(`[^a-zA-Z0-9.\-_]`)
		safeFilename := reFile.ReplaceAllString(filepath.Base(header.Filename), "_")
		objectKey = safePrefix + "/" + safeFilename
	} else {
		shortHash := hashStr[:8]
		objectKey = generateObjectKey(pathPrefix, gameSlug, header.Filename, shortHash)
	}

	cfg, err := getS3Config(targetBucketType, isVideo)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": err.Error()})
		return
	}

	// 7. Dedup check.
	_, err = cfg.Client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String(cfg.Bucket),
		Key:    aws.String(objectKey),
	})
	if err == nil {
		respondExisting(c, cfg, objectKey, header.Filename, string(targetBucketType))
		return
	}
	var apiError smithy.APIError
	if !errors.As(err, &apiError) || apiError.ErrorCode() != "NotFound" {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to check for file existence"})
		return
	}

	// 8. Stream the upload from the temp file (bounded memory, internal multipart).
	if _, err := s3Uploader.Upload(ctx, &s3.PutObjectInput{
		Bucket:      aws.String(cfg.Bucket),
		Key:         aws.String(objectKey),
		Body:        tmpFile,
		ContentType: aws.String(contentType),
	}); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("Failed to upload file to storage: %v", err)})
		return
	}

	regBucket := string(targetBucketType)
	if regBucket == "" {
		regBucket = "images"
	}
	fileExt := strings.TrimPrefix(filepath.Ext(header.Filename), ".")
	if regErr := registerAssetInBackend(ctx, c.GetHeader("Authorization"), objectKey, fmt.Sprintf("%s/%s", cfg.PublicURL, objectKey), regBucket, contentType, fileExt, header.Size, hashStr); regErr != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("File uploaded to storage but failed to register asset in database: %v", regErr)})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message":         "File uploaded successfully",
		"url":             objectKey,
		"filename":        header.Filename,
		"full_url":        fmt.Sprintf("%s/%s", cfg.PublicURL, objectKey),
		"mime_type":       contentType,
		"extension":       fileExt,
		"file_size_bytes": header.Size,
		"checksum":        hashStr,
	})
}

func respondExisting(c *gin.Context, cfg *S3Config, objectKey, filename, bucketType string) {
	regBucket := bucketType
	if regBucket == "" {
		regBucket = "images"
	}
	fileExt := strings.TrimPrefix(filepath.Ext(filename), ".")
	if regErr := registerAssetInBackend(c.Request.Context(), c.GetHeader("Authorization"), objectKey, fmt.Sprintf("%s/%s", cfg.PublicURL, objectKey), regBucket, "", fileExt, 0, ""); regErr != nil {
		log.Printf("[WARN] Asset registration failed for existing key %s: %v", objectKey, regErr)
	}
	c.JSON(http.StatusOK, gin.H{
		"message":  "File already exists",
		"url":      objectKey,
		"filename": filename,
		"full_url": fmt.Sprintf("%s/%s", cfg.PublicURL, objectKey),
	})
}

func checkFontSecurity(head []byte) error {
	if len(head) >= 4 {
		if head[0] == 'M' && head[1] == 'Z' {
			return errors.New("security violation: Windows Executable/DLL files are not allowed")
		}
		if head[0] == 0x7F && head[1] == 'E' && head[2] == 'L' && head[3] == 'F' {
			return errors.New("security violation: Linux Executable/ELF files are not allowed")
		}
	}
	headLen := len(head)
	if headLen > 200 {
		headLen = 200
	}
	headStr := strings.ToLower(string(head[:headLen]))
	if strings.Contains(headStr, "<?php") || strings.Contains(headStr, "<script") ||
		strings.Contains(headStr, "<?xml") || strings.Contains(headStr, "<html") {
		return errors.New("security violation: scripts, PHP, or HTML files are not allowed")
	}
	if strings.HasPrefix(headStr, "#!") {
		return errors.New("security violation: shell scripts are not allowed")
	}
	return nil
}

func getContentType(ext string) string {
	switch ext {
	case ".jpeg", ".jpg":
		return "image/jpeg"
	case ".png":
		return "image/png"
	case ".gif":
		return "image/gif"
	case ".webp":
		return "image/webp"
	case ".avif":
		return "image/avif"
	case ".mp4":
		return "video/mp4"
	case ".webm":
		return "video/webm"
	case ".mov":
		return "video/quicktime"
	case ".avi":
		return "video/x-msvideo"
	// Font formats
	case ".ttf":
		return "font/ttf"
	case ".otf":
		return "font/otf"
	case ".woff":
		return "font/woff"
	case ".woff2":
		return "font/woff2"
	case ".zip":
		return "application/zip"
	case ".7z":
		return "application/x-7z-compressed"
	case ".rar":
		return "application/vnd.rar"
	case ".jar":
		return "application/java-archive"
	case ".tar", ".gz":
		return "application/x-tar"
	case ".manifest":
		return "text/plain"
	// Unity AssetBundle and other binary blobs (no extension or unknown)
	default:
		return "application/octet-stream"
	}
}

func getEnv(key, fallback string) string {
	if value, ok := os.LookupEnv(key); ok {
		return value
	}
	return fallback
}

// ---------------------------------------------------------------------------
// Multipart Handlers (Client-driven chunked upload for SDK compatibility)
// ---------------------------------------------------------------------------

func initiateMultipartUploadHandler(c *gin.Context) {
	ctx := c.Request.Context()
	targetBucketType := BucketType(c.Query("bucket"))
	pathPrefix := c.Query("path")
	gameSlug := c.Query("game")
	filename := c.Query("filename")
	contentType := c.Query("contentType")

	if targetBucketType == BucketStorage {
		if gameSlug == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "game slug is required for storage bucket"})
			return
		}
		if isGenericSlug(gameSlug) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "generic game slugs are not allowed for storage bucket"})
			return
		}

		isDev := false
		if val, exists := c.Get("is_developer"); exists {
			if b, ok := val.(bool); ok {
				isDev = b
			}
		}
		limit := maxStorageSizeNonDev
		if isDev {
			limit = maxStorageSizeDev
		}

		if fileSizeStr := c.Query("fileSize"); fileSizeStr != "" {
			if sz, err := strconv.ParseInt(fileSizeStr, 10, 64); err == nil && sz > int64(limit) {
				limitInGB := float64(limit) / (1024 * 1024 * 1024)
				c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("File size exceeds the limit of %.0f GB for your account status", limitInGB)})
				return
			}
		}
	}

	if targetBucketType == BucketMods {
		if filename != "" && !isAllowedModExtension(filename) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid file extension for mods. Allowed extensions: .zip, .rar, .7z, .tar.gz, .lpack, .jar, .pak, .modpak"})
			return
		}
		isDev := false
		if val, exists := c.Get("is_developer"); exists {
			if b, ok := val.(bool); ok {
				isDev = b
			}
		}
		limit := maxModSizeDefault
		if isDev {
			limit = maxModSizeDev
		}
		if fileSizeStr := c.Query("fileSize"); fileSizeStr != "" {
			if sz, err := strconv.ParseInt(fileSizeStr, 10, 64); err == nil && sz > int64(limit) {
				limitInGB := float64(limit) / (1024 * 1024 * 1024)
				c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("File size exceeds the limit of %.0f GB for mods", limitInGB)})
				return
			}
		}
	}

	if filename == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "filename query parameter is required"})
		return
	}

	ext := strings.ToLower(filepath.Ext(filename))
	isVideo := false
	if strings.HasPrefix(contentType, "video/") || strings.Contains(".mp4.webm.mov.mkv.avi", ext) {
		isVideo = true
	}

	derivedType, metaErr := validateMultipartUploadMeta(targetBucketType, filename)
	if metaErr != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": metaErr.Error()})
		return
	}
	contentType = derivedType

	cfg, err := getS3Config(targetBucketType, isVideo)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": err.Error()})
		return
	}

	objectKey := generateObjectKey(pathPrefix, gameSlug, filename, "")

	output, err := cfg.Client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket:      aws.String(cfg.Bucket),
		Key:         aws.String(objectKey),
		ContentType: aws.String(contentType),
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("Failed to initiate multipart upload: %v", err)})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"uploadId": *output.UploadId,
		"key":      *output.Key,
		"bucket":   cfg.Bucket,
		"isVideo":  isVideo,
	})
}

func uploadPartHandler(c *gin.Context) {
	ctx := c.Request.Context()
	uploadId := c.Query("uploadId")
	key := c.Query("key")
	partNumberStr := c.Query("partNumber")
	bucket := c.Query("bucket")
	isVideoStr := c.Query("isVideo")

	if uploadId == "" || key == "" || partNumberStr == "" || bucket == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "uploadId, key, partNumber, and bucket are required"})
		return
	}

	var partNumber int32
	fmt.Sscanf(partNumberStr, "%d", &partNumber)

	isVideo := isVideoStr == "true"
	targetBucketType := BucketType(c.Query("bucketType"))
	cfg, err := getS3Config(targetBucketType, isVideo)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": err.Error()})
		return
	}

	body, err := io.ReadAll(c.Request.Body)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to read part data"})
		return
	}

	if partNumber == 1 {
		if err := validateMultipartContent(key, body); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
	}

	output, err := cfg.Client.UploadPart(ctx, &s3.UploadPartInput{
		Bucket:     aws.String(bucket),
		Key:        aws.String(key),
		UploadId:   aws.String(uploadId),
		PartNumber: &partNumber,
		Body:       bytes.NewReader(body),
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("Failed to upload part: %v", err)})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"etag": *output.ETag,
	})
}

type LocalCompletedPart struct {
	ETag       string `json:"etag" binding:"required"`
	PartNumber int32  `json:"partNumber" binding:"required"`
}

type CompleteMultipartRequest struct {
	UploadId   string               `json:"uploadId" binding:"required"`
	Key        string               `json:"key" binding:"required"`
	Bucket     string               `json:"bucket" binding:"required"`
	Parts      []LocalCompletedPart `json:"parts" binding:"required"`
	IsVideo    bool                 `json:"isVideo"`
	BucketType BucketType           `json:"bucketType"`
}

func completeMultipartUploadHandler(c *gin.Context) {
	ctx := c.Request.Context()
	var req CompleteMultipartRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	hasFirstPart := false
	for _, p := range req.Parts {
		if p.PartNumber == 1 {
			hasFirstPart = true
			break
		}
	}
	if !hasFirstPart {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Multipart upload must include part 1"})
		return
	}

	cfg, err := getS3Config(req.BucketType, req.IsVideo)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": err.Error()})
		return
	}

	completedParts := make([]types.CompletedPart, len(req.Parts))
	for i, p := range req.Parts {
		completedParts[i] = types.CompletedPart{
			ETag:       aws.String(p.ETag),
			PartNumber: aws.Int32(p.PartNumber),
		}
	}

	_, err = cfg.Client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket:   aws.String(req.Bucket),
		Key:      aws.String(req.Key),
		UploadId: aws.String(req.UploadId),
		MultipartUpload: &types.CompletedMultipartUpload{
			Parts: completedParts,
		},
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("Failed to complete multipart upload: %v", err)})
		return
	}

	authHeader := c.GetHeader("Authorization")
	regBucket := string(req.BucketType)
	if regBucket == "" {
		regBucket = "storage"
	}
	multiExt := strings.TrimPrefix(filepath.Ext(req.Key), ".")
	if regErr := registerAssetInBackend(ctx, authHeader, req.Key, fmt.Sprintf("%s/%s", cfg.PublicURL, req.Key), regBucket, "", multiExt, 0, ""); regErr != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("Upload completed but failed to register asset in database: %v", regErr)})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message":  "Upload completed successfully",
		"key":      req.Key,
		"url":      req.Key,
		"full_url": fmt.Sprintf("%s/%s", cfg.PublicURL, req.Key),
	})
}

func abortMultipartUploadHandler(c *gin.Context) {
	ctx := c.Request.Context()
	uploadId := c.Query("uploadId")
	key := c.Query("key")
	bucket := c.Query("bucket")
	isVideo := c.Query("isVideo") == "true"
	bucketType := BucketType(c.Query("bucketType"))

	if uploadId == "" || key == "" || bucket == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "uploadId, key, and bucket are required"})
		return
	}

	cfg, err := getS3Config(bucketType, isVideo)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": err.Error()})
		return
	}

	_, err = cfg.Client.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{
		Bucket:   aws.String(bucket),
		Key:      aws.String(key),
		UploadId: aws.String(uploadId),
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("Failed to abort multipart upload: %v", err)})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "Upload aborted successfully"})
}

// ---------------------------------------------------------------------------
// Delete
// ---------------------------------------------------------------------------

func deleteHandler(c *gin.Context) {
	ctx := c.Request.Context()
	key := c.Query("key")
	targetBucketType := BucketType(c.Query("bucket"))
	isVideo := c.Query("isVideo") == "true"

	if key == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "key query parameter is required"})
		return
	}

	cfg, err := getS3Config(targetBucketType, isVideo)
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": err.Error()})
		return
	}

	_, err = cfg.Client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String(cfg.Bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("Failed to delete object: %v", err)})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "Object deleted successfully"})
}

// ---------------------------------------------------------------------------
// Backend asset registration
// ---------------------------------------------------------------------------

func registerAssetInBackend(ctx context.Context, authHeader, key, fullUrl, bucket, mimeType, extension string, fileSizeBytes int64, checksum string) error {
	if backendAPIURL == "" {
		log.Println("BACKEND_API_URL is not set; skipping asset registration")
		return nil
	}

	payload := map[string]interface{}{
		"key":           key,
		"url":           fullUrl,
		"bucket":        bucket,
		"mimeType":      mimeType,
		"extension":     extension,
		"fileSizeBytes": fileSizeBytes,
		"checksum":      checksum,
	}
	jsonPayload, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("failed to marshal asset registration payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, "POST", fmt.Sprintf("%s/api/assets", backendAPIURL), bytes.NewBuffer(jsonPayload))
	if err != nil {
		return fmt.Errorf("failed to create registration request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("failed to call asset registration endpoint: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		bodyBytes, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("asset registration returned non-OK status %d: %s", resp.StatusCode, string(bodyBytes))
	}

	log.Printf("Asset successfully registered in backend: key=%s (mime=%s, size=%d)", key, mimeType, fileSizeBytes)
	return nil
}
