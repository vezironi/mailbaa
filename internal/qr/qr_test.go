package qr

import (
	"bytes"
	"encoding/hex"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Reed-Solomon vectors for version 1-M (10 EC codewords): the ISO/IEC 18004
// Annex I worked example ("01234567") and the widely published "HELLO
// WORLD" 1-M example (thonky.com QR tutorial).
func TestReedSolomonVectors(t *testing.T) {
	for _, tc := range []struct{ data, ec string }{
		{"10 20 0C 56 61 80 EC 11 EC 11 EC 11 EC 11 EC 11", "A5 24 D4 C1 ED 36 C7 87 2C 55"},
		{"20 5B 0B 78 D1 72 DC 4D 43 40 EC 11 EC 11 EC 11", "C4 23 27 77 EB D7 E7 E2 5D 17"},
	} {
		got := rsRemainder(unhex(t, tc.data), rsDivisor(10))
		if want := unhex(t, tc.ec); !bytes.Equal(got, want) {
			t.Errorf("EC for %s:\n got % X\nwant % X", tc.data, got, want)
		}
	}
}

// Format information (ISO/IEC 18004 Table C.1) and version information
// (Table D.1) bit strings.
func TestFormatAndVersionBits(t *testing.T) {
	for mask, want := range []uint32{
		0b101010000010010, 0b101000100100101, 0b101111001111100, 0b101101101001011,
		0b100010111111001, 0b100000011001110, 0b100111110010111, 0b100101010100000,
	} {
		if got := formatBits(mask); got != want {
			t.Errorf("M mask %d: got %015b want %015b", mask, got, want)
		}
	}
	for v, want := range map[int]uint32{7: 0x07C94, 8: 0x085BC, 9: 0x09A99, 10: 0x0A4D3} {
		if got := versionBits(v); got != want {
			t.Errorf("version %d: got %018b want %018b", v, got, want)
		}
	}
}

func TestVersionSelection(t *testing.T) {
	for _, tc := range []struct{ n, version int }{
		{1, 1}, {14, 1}, {15, 2}, {26, 2}, {42, 3}, {62, 4}, {84, 5}, {106, 6},
		{122, 7}, {152, 8}, {180, 9}, {213, 10},
	} {
		c, err := Encode(bytes.Repeat([]byte{'a'}, tc.n))
		if err != nil {
			t.Fatalf("%d bytes: %v", tc.n, err)
		}
		if c.Version != tc.version || c.Size != 17+4*tc.version {
			t.Errorf("%d bytes: version %d size %d, want version %d", tc.n, c.Version, c.Size, tc.version)
		}
	}
	if _, err := Encode(bytes.Repeat([]byte{'a'}, 214)); err != ErrTooLong {
		t.Fatalf("214 bytes: %v", err)
	}
}

// Function patterns and the format/version areas of an encoded symbol.
func TestStructure(t *testing.T) {
	c, err := Encode([]byte("otpauth://totp/mailbaa:admin?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=mailbaa&algorithm=SHA1&digits=6&period=30"))
	if err != nil {
		t.Fatal(err)
	}
	n := c.Size
	finder := func(x0, y0 int) {
		for y := -1; y <= 7; y++ {
			for x := -1; x <= 7; x++ {
				if x0+x < 0 || y0+y < 0 || x0+x >= n || y0+y >= n {
					continue
				}
				d := max(abs(x-3), abs(y-3))
				want := d != 2 && d != 4 // ring at distance 2 light, separator light
				if got := c.Dark(x0+x, y0+y); got != want {
					t.Fatalf("finder at %d,%d module %d,%d: %v", x0, y0, x, y, got)
				}
			}
		}
	}
	finder(0, 0)
	finder(n-7, 0)
	finder(0, n-7)
	for i := 8; i < n-8; i++ {
		if c.Dark(i, 6) != (i%2 == 0) || c.Dark(6, i) != (i%2 == 0) {
			t.Fatalf("timing pattern at %d", i)
		}
	}
	if !c.Dark(8, n-8) {
		t.Fatal("dark module missing")
	}
	// Both copies of the format information decode to level M and the
	// chosen mask.
	var a, b uint32
	for i := 0; i <= 5; i++ {
		a |= bit(c.Dark(8, i)) << i
	}
	a |= bit(c.Dark(8, 7))<<6 | bit(c.Dark(8, 8))<<7 | bit(c.Dark(7, 8))<<8
	for i := 9; i < 15; i++ {
		a |= bit(c.Dark(14-i, 8)) << i
	}
	for i := 0; i < 8; i++ {
		b |= bit(c.Dark(n-1-i, 8)) << i
	}
	for i := 8; i < 15; i++ {
		b |= bit(c.Dark(8, n-15+i)) << i
	}
	if a != b || a != formatBits(c.Mask) {
		t.Fatalf("format bits %015b / %015b, want %015b", a, b, formatBits(c.Mask))
	}
	if c.Version >= 7 {
		var v1, v2 uint32
		for i := 0; i < 18; i++ {
			v1 |= bit(c.Dark(n-11+i%3, i/3)) << i
			v2 |= bit(c.Dark(i/3, n-11+i%3)) << i
		}
		if v1 != versionBits(c.Version) || v2 != v1 {
			t.Fatalf("version bits %018b %018b", v1, v2)
		}
	}
}

func bit(b bool) uint32 {
	if b {
		return 1
	}
	return 0
}

func matrixText(c *Code) string {
	var sb strings.Builder
	for y := 0; y < c.Size; y++ {
		for x := 0; x < c.Size; x++ {
			if c.Dark(x, y) {
				sb.WriteByte('1')
			} else {
				sb.WriteByte('0')
			}
		}
		sb.WriteByte('\n')
	}
	return sb.String()
}

// goldenInput was encoded once, rendered to PNG (QR_WRITE_PNG) and decoded
// back to this exact string with zbarimg (zbar-tools, Debian); the matrix
// is testdata/golden.txt.
const goldenInput = "otpauth://totp/mailbaa:admin?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=mailbaa&algorithm=SHA1&digits=6&period=30"

func TestGoldenMatrix(t *testing.T) {
	c, err := Encode([]byte(goldenInput))
	if err != nil {
		t.Fatal(err)
	}
	got := matrixText(c)
	if dir := os.Getenv("QR_WRITE_PNG"); dir != "" {
		if err := os.WriteFile(filepath.Join(dir, "golden.png"), pngBytes(t, c, 8), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join("testdata", "golden.txt"), []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(filepath.Join("testdata", "golden.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if got != strings.ReplaceAll(string(want), "\r\n", "\n") {
		t.Fatalf("matrix differs from golden:\n%s", got)
	}
}

func TestSVG(t *testing.T) {
	c, err := Encode([]byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	svg := c.SVG(4)
	n := c.Size + 8
	if !strings.HasPrefix(svg, "<svg ") || !strings.Contains(svg, `viewBox="0 0 `+strconv.Itoa(n)+" "+strconv.Itoa(n)+`"`) || !strings.HasSuffix(svg, "</svg>") {
		t.Fatalf("svg: %s", svg)
	}
	if strings.ContainsAny(svg, "<>") && strings.Count(svg, "<path") != 1 {
		t.Fatalf("expected one path: %s", svg)
	}
}

// pngBytes renders c with a 4 module quiet zone for the external decoder.
func pngBytes(t *testing.T, c *Code, scale int) []byte {
	t.Helper()
	n := (c.Size + 8) * scale
	img := image.NewGray(image.Rect(0, 0, n, n))
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			mx, my := x/scale-4, y/scale-4
			v := uint8(255)
			if mx >= 0 && my >= 0 && mx < c.Size && my < c.Size && c.Dark(mx, my) {
				v = 0
			}
			img.SetGray(x, y, color.Gray{Y: v})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestWriteSamples writes one PNG per version (1..10) into QR_WRITE_PNG for
// a manual decode check with an external decoder; skipped otherwise.
func TestWriteSamples(t *testing.T) {
	dir := os.Getenv("QR_WRITE_PNG")
	if dir == "" {
		t.Skip("QR_WRITE_PNG not set")
	}
	for _, n := range []int{14, 26, 42, 62, 84, 106, 122, 152, 180, 213} {
		in := make([]byte, n)
		for i := range in {
			in[i] = "abcdefghijklmnopqrstuvwxyz0123456789"[i%36]
		}
		c, err := Encode(in)
		if err != nil {
			t.Fatal(err)
		}
		name := filepath.Join(dir, "v"+strconv.Itoa(c.Version)+".png")
		if err := os.WriteFile(name, pngBytes(t, c, 4), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name+".txt", in, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
