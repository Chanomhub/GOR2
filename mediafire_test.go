package main

import "testing"

func TestMfUnitUploaded(t *testing.T) {
	// bitmap words: little-endian bits per 16-bit word (per MediaFire API)
	words := []int{0b101} // bits 0 and 2 set
	cases := []struct {
		unit int
		want bool
	}{
		{0, true}, {1, false}, {2, true}, {3, false},
		{16, false}, // second word, absent -> not uploaded
	}
	for _, c := range cases {
		if got := mfUnitUploaded(words, c.unit); got != c.want {
			t.Errorf("mfUnitUploaded(words, %d) = %v, want %v", c.unit, got, c.want)
		}
	}
}

func TestMfFilePage(t *testing.T) {
	got := mfFilePage("abc123", "my mod pack.zip")
	want := "https://www.mediafire.com/file/abc123/my%20mod%20pack.zip"
	if got != want {
		t.Errorf("mfFilePage = %q, want %q", got, want)
	}
}
