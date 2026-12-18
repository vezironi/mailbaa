// Package qr is a small QR Code (ISO/IEC 18004) encoder: byte mode, error
// correction level M, versions 1 to 10 (up to 213 bytes), enough for an
// otpauth:// URI. It renders to SVG.
package qr

import (
	"errors"
	"strconv"
	"strings"
)

// ErrTooLong is returned for input that does not fit version 10-M.
var ErrTooLong = errors.New("qr: data too long")

const maxVersion = 10

// ecBlocks describes the level M block structure of one version: EC
// codewords per block and the data codewords of each block (ISO/IEC 18004
// Table 9).
type ecBlocks struct {
	ecLen  int
	blocks []int
}

var levelM = [maxVersion + 1]ecBlocks{
	1:  {10, []int{16}},
	2:  {16, []int{28}},
	3:  {26, []int{44}},
	4:  {18, []int{32, 32}},
	5:  {24, []int{43, 43}},
	6:  {16, []int{27, 27, 27, 27}},
	7:  {18, []int{31, 31, 31, 31}},
	8:  {22, []int{38, 38, 39, 39}},
	9:  {22, []int{36, 36, 36, 37, 37}},
	10: {26, []int{43, 43, 43, 43, 44}},
}

// alignment pattern centre coordinates (Annex E).
var alignment = [maxVersion + 1][]int{
	2: {6, 18}, 3: {6, 22}, 4: {6, 26}, 5: {6, 30}, 6: {6, 34},
	7: {6, 22, 38}, 8: {6, 24, 42}, 9: {6, 26, 46}, 10: {6, 28, 50},
}

// Code is an encoded symbol.
type Code struct {
	Version int
	Size    int // modules per side
	Mask    int
	dark    []bool
	fn      []bool // function pattern modules (not data)
}

// Dark reports whether the module at column x, row y is dark.
func (c *Code) Dark(x, y int) bool { return c.dark[y*c.Size+x] }

func dataCapacity(v int) int {
	n := 0
	for _, b := range levelM[v].blocks {
		n += b
	}
	return n
}

// Encode encodes data in byte mode at level M using the smallest version
// that fits, choosing the mask with the lowest penalty score.
func Encode(data []byte) (*Code, error) {
	v := 1
	for ; v <= maxVersion; v++ {
		if 4+countBits(v)+8*len(data) <= 8*dataCapacity(v) {
			break
		}
	}
	if v > maxVersion {
		return nil, ErrTooLong
	}
	codewords := addEC(v, dataCodewords(v, data))
	c := &Code{Version: v, Size: 17 + 4*v}
	c.dark = make([]bool, c.Size*c.Size)
	c.fn = make([]bool, c.Size*c.Size)
	c.drawFunctionPatterns()
	c.drawData(codewords)
	best, bestScore := 0, -1
	for m := 0; m < 8; m++ {
		c.applyMask(m)
		c.drawFormat(m)
		if s := c.penalty(); bestScore < 0 || s < bestScore {
			best, bestScore = m, s
		}
		c.applyMask(m) // XOR again undoes it
	}
	c.Mask = best
	c.applyMask(best)
	c.drawFormat(best)
	return c, nil
}

func countBits(v int) int {
	if v < 10 {
		return 8
	}
	return 16
}

type bitBuf struct {
	b []byte
	n int // bits used
}

func (bb *bitBuf) put(val uint32, bits int) {
	for i := bits - 1; i >= 0; i-- {
		if bb.n%8 == 0 {
			bb.b = append(bb.b, 0)
		}
		if val>>i&1 == 1 {
			bb.b[bb.n/8] |= 0x80 >> (bb.n % 8)
		}
		bb.n++
	}
}

// dataCodewords builds the mode indicator, count, data, terminator and pad
// codewords for version v.
func dataCodewords(v int, data []byte) []byte {
	capBits := 8 * dataCapacity(v)
	var bb bitBuf
	bb.put(0b0100, 4)
	bb.put(uint32(len(data)), countBits(v))
	for _, d := range data {
		bb.put(uint32(d), 8)
	}
	bb.put(0, min(4, capBits-bb.n))
	bb.put(0, (8-bb.n%8)%8)
	for pad := byte(0xEC); bb.n < capBits; pad ^= 0xEC ^ 0x11 {
		bb.put(uint32(pad), 8)
	}
	return bb.b
}

// addEC splits data into blocks, appends each block's Reed-Solomon
// codewords and interleaves the result.
func addEC(v int, data []byte) []byte {
	spec := levelM[v]
	div := rsDivisor(spec.ecLen)
	var blocks, ecs [][]byte
	off := 0
	for _, n := range spec.blocks {
		b := data[off : off+n]
		off += n
		blocks = append(blocks, b)
		ecs = append(ecs, rsRemainder(b, div))
	}
	var out []byte
	for i := 0; i < spec.blocks[len(spec.blocks)-1]; i++ {
		for _, b := range blocks {
			if i < len(b) {
				out = append(out, b[i])
			}
		}
	}
	for i := 0; i < spec.ecLen; i++ {
		for _, e := range ecs {
			out = append(out, e[i])
		}
	}
	return out
}

// gfMul multiplies in GF(2^8) with the QR polynomial x^8+x^4+x^3+x^2+1.
func gfMul(x, y byte) byte {
	var z int
	for i := 7; i >= 0; i-- {
		z = (z << 1) ^ ((z >> 7) * 0x11D)
		z ^= int(y>>i&1) * int(x)
	}
	return byte(z)
}

// rsDivisor returns the generator polynomial of the given degree, highest
// coefficient (always 1) omitted: (x-α^0)(x-α^1)...(x-α^(degree-1)).
func rsDivisor(degree int) []byte {
	div := make([]byte, degree)
	div[degree-1] = 1
	root := byte(1)
	for i := 0; i < degree; i++ {
		for j := range div {
			div[j] = gfMul(div[j], root)
			if j+1 < len(div) {
				div[j] ^= div[j+1]
			}
		}
		root = gfMul(root, 2)
	}
	return div
}

// rsRemainder returns the EC codewords of data for the divisor.
func rsRemainder(data, div []byte) []byte {
	res := make([]byte, len(div))
	for _, b := range data {
		f := b ^ res[0]
		copy(res, res[1:])
		res[len(res)-1] = 0
		for i := range res {
			res[i] ^= gfMul(div[i], f)
		}
	}
	return res
}

func (c *Code) set(x, y int, dark bool) {
	c.dark[y*c.Size+x] = dark
	c.fn[y*c.Size+x] = true
}

func (c *Code) drawFunctionPatterns() {
	n := c.Size
	for i := 0; i < n; i++ {
		c.set(6, i, i%2 == 0)
		c.set(i, 6, i%2 == 0)
	}
	c.drawFinder(3, 3)
	c.drawFinder(n-4, 3)
	c.drawFinder(3, n-4)
	al := alignment[c.Version]
	for i, ax := range al {
		for j, ay := range al {
			if (i == 0 && j == 0) || (i == 0 && j == len(al)-1) || (i == len(al)-1 && j == 0) {
				continue // overlaps a finder
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					c.set(ax+dx, ay+dy, max(abs(dx), abs(dy)) != 1)
				}
			}
		}
	}
	c.drawFormat(0) // reserve the areas; real bits are drawn after masking
	if c.Version >= 7 {
		bits := versionBits(c.Version)
		for i := 0; i < 18; i++ {
			d := bits>>i&1 == 1
			a, b := n-11+i%3, i/3
			c.set(a, b, d)
			c.set(b, a, d)
		}
	}
}

// drawFinder draws a finder pattern centred at (cx, cy) with its separator.
func (c *Code) drawFinder(cx, cy int) {
	for dy := -4; dy <= 4; dy++ {
		for dx := -4; dx <= 4; dx++ {
			x, y := cx+dx, cy+dy
			if x < 0 || y < 0 || x >= c.Size || y >= c.Size {
				continue
			}
			d := max(abs(dx), abs(dy))
			c.set(x, y, d != 2 && d != 4)
		}
	}
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// formatBits returns the 15 bit format information for level M and mask:
// BCH(15,5) with generator 0x537, XORed with 0x5412.
func formatBits(mask int) uint32 {
	data := uint32(0b00<<3 | mask) // level M is 00
	rem := data
	for i := 0; i < 10; i++ {
		rem = rem<<1 ^ (rem>>9)*0x537
	}
	return (data<<10 | rem&0x3FF) ^ 0x5412
}

// versionBits returns the 18 bit version information: BCH(18,6), 0x1F25.
func versionBits(v int) uint32 {
	rem := uint32(v)
	for i := 0; i < 12; i++ {
		rem = rem<<1 ^ (rem>>11)*0x1F25
	}
	return uint32(v)<<12 | rem&0xFFF
}

func (c *Code) drawFormat(mask int) {
	bits := formatBits(mask)
	b := func(i int) bool { return bits>>i&1 == 1 }
	n := c.Size
	for i := 0; i <= 5; i++ {
		c.set(8, i, b(i))
	}
	c.set(8, 7, b(6))
	c.set(8, 8, b(7))
	c.set(7, 8, b(8))
	for i := 9; i < 15; i++ {
		c.set(14-i, 8, b(i))
	}
	for i := 0; i < 8; i++ {
		c.set(n-1-i, 8, b(i))
	}
	for i := 8; i < 15; i++ {
		c.set(8, n-15+i, b(i))
	}
	c.set(8, n-8, true) // dark module
}

// drawData places the codewords in the two-column zigzag, skipping
// function modules; remainder bits stay light.
func (c *Code) drawData(cw []byte) {
	n := c.Size
	i := 0
	for right := n - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		upward := (right+1)&2 == 0
		for vert := 0; vert < n; vert++ {
			y := vert
			if upward {
				y = n - 1 - vert
			}
			for j := 0; j < 2; j++ {
				x := right - j
				if c.fn[y*n+x] || i >= len(cw)*8 {
					continue
				}
				c.dark[y*n+x] = cw[i>>3]>>(7-i&7)&1 == 1
				i++
			}
		}
	}
}

func maskBit(m, x, y int) bool {
	switch m {
	case 0:
		return (x+y)%2 == 0
	case 1:
		return y%2 == 0
	case 2:
		return x%3 == 0
	case 3:
		return (x+y)%3 == 0
	case 4:
		return (x/3+y/2)%2 == 0
	case 5:
		return x*y%2+x*y%3 == 0
	case 6:
		return (x*y%2+x*y%3)%2 == 0
	default:
		return ((x+y)%2+x*y%3)%2 == 0
	}
}

func (c *Code) applyMask(m int) {
	for y := 0; y < c.Size; y++ {
		for x := 0; x < c.Size; x++ {
			if !c.fn[y*c.Size+x] && maskBit(m, x, y) {
				c.dark[y*c.Size+x] = !c.dark[y*c.Size+x]
			}
		}
	}
}

// penalty scores the symbol by the four rules of ISO/IEC 18004 7.8.3.
func (c *Code) penalty() int {
	n := c.Size
	score := 0
	line := make([]bool, n)
	finderA := []bool{true, false, true, true, true, false, true, false, false, false, false}
	finderB := []bool{false, false, false, false, true, false, true, true, true, false, true}
	for dir := 0; dir < 2; dir++ {
		for i := 0; i < n; i++ {
			for j := 0; j < n; j++ {
				if dir == 0 {
					line[j] = c.Dark(j, i)
				} else {
					line[j] = c.Dark(i, j)
				}
			}
			run := 1
			for j := 1; j <= n; j++ {
				if j < n && line[j] == line[j-1] {
					run++
					continue
				}
				if run >= 5 {
					score += 3 + run - 5
				}
				run = 1
			}
			for j := 0; j+11 <= n; j++ {
				if match(line[j:j+11], finderA) || match(line[j:j+11], finderB) {
					score += 40
				}
			}
		}
	}
	darkCount := 0
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			d := c.Dark(x, y)
			if d {
				darkCount++
			}
			if x+1 < n && y+1 < n && d == c.Dark(x+1, y) && d == c.Dark(x, y+1) && d == c.Dark(x+1, y+1) {
				score += 3
			}
		}
	}
	total := n * n
	k := (abs(darkCount*20-total*10)+total-1)/total - 1
	score += k * 10
	return score
}

func match(a, b []bool) bool {
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// SVG renders the symbol as a standalone SVG document with quiet modules
// of light border on each side. It scales to its container (no width or
// height attribute).
func (c *Code) SVG(quiet int) string {
	n := c.Size + 2*quiet
	var sb strings.Builder
	sb.WriteString(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 `)
	sb.WriteString(strconv.Itoa(n) + " " + strconv.Itoa(n))
	sb.WriteString(`" shape-rendering="crispEdges" role="img"><rect width="100%" height="100%" fill="#fff"/><path fill="#000" d="`)
	for y := 0; y < c.Size; y++ {
		for x := 0; x < c.Size; x++ {
			if c.Dark(x, y) {
				sb.WriteString("M" + strconv.Itoa(x+quiet) + " " + strconv.Itoa(y+quiet) + "h1v1h-1z")
			}
		}
	}
	sb.WriteString(`"/></svg>`)
	return sb.String()
}
