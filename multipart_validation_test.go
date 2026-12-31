package main

import (
	"testing"
)

func TestValidateMultipartUploadMeta(t *testing.T) {
	cases := []struct {
		bucket BucketType
		name   string
		ok     bool
		wantCt string
	}{
		{BucketImages, "cover.png", true, "image/png"},
		{BucketImages, "clip.mp4", true, "video/mp4"},
		{BucketImages, "payload.html", false, ""},
		{BucketImages, "payload.svg", false, ""},
		{BucketImages, "notes.txt", false, ""},
		{BucketFonts, "ui.otf", true, "font/otf"},
		{BucketFonts, "page.html", false, ""},
		{BucketFonts, "image.png", false, ""},
		{BucketMods, "mod.zip", true, "application/zip"},
		{BucketMods, "mod.html", false, ""},
		{BucketStorage, "game.pak", true, "application/octet-stream"},
		{BucketStorage, "evil.html", false, ""},
	}

	for _, tc := range cases {
		got, err := validateMultipartUploadMeta(tc.bucket, tc.name)
		if tc.ok {
			if err != nil {
				t.Errorf("%s/%s: unexpected error %v", tc.bucket, tc.name, err)
				continue
			}
			if got != tc.wantCt {
				t.Errorf("%s/%s: contentType = %q, want %q", tc.bucket, tc.name, got, tc.wantCt)
			}
		} else if err == nil {
			t.Errorf("%s/%s: want error, got %q", tc.bucket, tc.name, got)
		}
	}
}

func TestValidateMultipartContent(t *testing.T) {
	html := []byte("<html><script>alert(1)</script></html>")
	png := []byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0}
	otf := []byte("OTTO\x00\x00\x00\x00")
	zip := []byte("PK\x03\x04\x00\x00\x00\x00")

	if err := validateMultipartContent("body/x/payload.html", html); err == nil {
		t.Error("html key should be rejected")
	}
	if err := validateMultipartContent("body/x/cover.png", png); err != nil {
		t.Errorf("valid png rejected: %v", err)
	}
	if err := validateMultipartContent("body/x/cover.png", html); err == nil {
		t.Error("html bytes under a png key should be rejected")
	}
	if err := validateMultipartContent("fonts/ui.otf", otf); err != nil {
		t.Errorf("valid otf rejected: %v", err)
	}
	if err := validateMultipartContent("fonts/ui.otf", html); err == nil {
		t.Error("html bytes under a font key should be rejected")
	}
	if err := validateMultipartContent("public/evil.html", html); err == nil {
		t.Error("storage html key should be rejected")
	}
	if err := validateMultipartContent("public/game.zip", zip); err != nil {
		t.Errorf("storage archive rejected: %v", err)
	}
}
