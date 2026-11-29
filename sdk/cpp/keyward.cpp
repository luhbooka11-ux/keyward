// ============================================================================
//  Keyward client SDK for Windows x64 - implementation.
//  See keyward.hpp for usage. Link: winhttp.lib bcrypt.lib   Build: /std:c++17
//
//  Verified: compiles clean under MSVC 2022 (cl /std:c++17 /W4 /WX), and the
//  embedded Ed25519 verifier + JSON/base64 were self-tested against signatures
//  produced by the server's own node:crypto Ed25519 scheme (see the
//  KEYWARD_SELFTEST build). Written against server/routes/client.js.
// ============================================================================

// ╔══════════════════════════════════════════════════════════════════════╗
// ║  CONFIG - paste these from your project's Developer Docs page.         ║
// ║  All four are PUBLIC values; nothing secret belongs here.             ║
// ╚══════════════════════════════════════════════════════════════════════╝
#define KEYWARD_BASE_URL   "https://your.keyward.server"
#define KEYWARD_APP_ID     "app_xxxxxxxxxxxxxxxxxxxx"
#define KEYWARD_PUBLIC_KEY "PASTE_BASE64_ED25519_PUBLIC_KEY_HERE"
#define KEYWARD_VERSION    "1.0.0"
#define KEYWARD_INTEGRITY  ""   // optional hex integrity tag; leave "" if unused
// ─────────────────────────────────────────────────────────────────────────

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <winhttp.h>
#include <bcrypt.h>
#include <intrin.h>
#include "keyward.hpp"

#include <string>
#include <vector>
#include <ctime>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <utility>
#ifdef KEYWARD_SELFTEST
#include <fstream>
#include <iterator>
#endif

#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "advapi32.lib")

// ===========================================================================
//  Embedded Ed25519 verification + SHA-512  (TweetNaCl, public domain,
//  https://tweetnacl.cr.yp.to/ - verify subset only). This is the security
//  core: it proves a response was signed by the server's private key.
//  Kept verbatim and isolated so it stays auditable; do not "optimise" it.
// ===========================================================================
namespace { namespace nacl {
#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable: 4244 4245 4018 4146)  // benign conversions in the reference code
#endif
#define FOR(i,n) for (i = 0;i < n;++i)
#define sv static void

typedef unsigned char u8;
typedef unsigned long u32;
typedef unsigned long long u64;
typedef long long i64;
typedef i64 gf[16];

static const gf
  gf0 = {0},
  gf1 = {1},
  D = {0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070, 0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203},
  D2 = {0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0, 0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406},
  X = {0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c, 0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169},
  Y = {0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666},
  I = {0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43, 0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83};

static u64 dl64(const u8 *x)
{
  u64 i,u=0;
  FOR(i,8) u=(u<<8)|x[i];
  return u;
}

sv ts64(u8 *x,u64 u)
{
  int i;
  for (i = 7;i >= 0;--i) { x[i] = u; u >>= 8; }
}

static int vn(const u8 *x,const u8 *y,int n)
{
  u32 i,d = 0;
  FOR(i,n) d |= x[i]^y[i];
  return (1 & ((d - 1) >> 8)) - 1;
}

static int crypto_verify_32(const u8 *x,const u8 *y)
{
  return vn(x,y,32);
}

sv set25519(gf r, const gf a)
{
  int i;
  FOR(i,16) r[i]=a[i];
}

sv car25519(gf o)
{
  int i;
  i64 c;
  FOR(i,16) {
    o[i]+=(1LL<<16);
    c=o[i]>>16;
    o[(i+1)*(i<15)]+=c-1+37*(c-1)*(i==15);
    o[i]-=c<<16;
  }
}

sv sel25519(gf p,gf q,int b)
{
  i64 t,i,c=~(b-1);
  FOR(i,16) {
    t= c&(p[i]^q[i]);
    p[i]^=t;
    q[i]^=t;
  }
}

sv pack25519(u8 *o,const gf n)
{
  int i,j,b;
  gf m,t;
  FOR(i,16) t[i]=n[i];
  car25519(t);
  car25519(t);
  car25519(t);
  FOR(j,2) {
    m[0]=t[0]-0xffed;
    for(i=1;i<15;i++) {
      m[i]=t[i]-0xffff-((m[i-1]>>16)&1);
      m[i-1]&=0xffff;
    }
    m[15]=t[15]-0x7fff-((m[14]>>16)&1);
    b=(m[15]>>16)&1;
    m[14]&=0xffff;
    sel25519(t,m,1-b);
  }
  FOR(i,16) {
    o[2*i]=t[i]&0xff;
    o[2*i+1]=t[i]>>8;
  }
}

static int neq25519(const gf a, const gf b)
{
  u8 c[32],d[32];
  pack25519(c,a);
  pack25519(d,b);
  return crypto_verify_32(c,d);
}

static u8 par25519(const gf a)
{
  u8 d[32];
  pack25519(d,a);
  return d[0]&1;
}

sv unpack25519(gf o, const u8 *n)
{
  int i;
  FOR(i,16) o[i]=n[2*i]+((i64)n[2*i+1]<<8);
  o[15]&=0x7fff;
}

sv A(gf o,const gf a,const gf b)
{
  int i;
  FOR(i,16) o[i]=a[i]+b[i];
}

sv Z(gf o,const gf a,const gf b)
{
  int i;
  FOR(i,16) o[i]=a[i]-b[i];
}

sv M(gf o,const gf a,const gf b)
{
  i64 i,j,t[31];
  FOR(i,31) t[i]=0;
  FOR(i,16) FOR(j,16) t[i+j]+=a[i]*b[j];
  FOR(i,15) t[i]+=38*t[i+16];
  FOR(i,16) o[i]=t[i];
  car25519(o);
  car25519(o);
}

sv S(gf o,const gf a)
{
  M(o,a,a);
}

sv inv25519(gf o,const gf i)
{
  gf c;
  int a;
  FOR(a,16) c[a]=i[a];
  for(a=253;a>=0;a--) {
    S(c,c);
    if(a!=2&&a!=4) M(c,c,i);
  }
  FOR(a,16) o[a]=c[a];
}

sv pow2523(gf o,const gf i)
{
  gf c;
  int a;
  FOR(a,16) c[a]=i[a];
  for(a=250;a>=0;a--) {
    S(c,c);
    if(a!=1) M(c,c,i);
  }
  FOR(a,16) o[a]=c[a];
}

static u64 R(u64 x,int c) { return (x >> c) | (x << (64 - c)); }
static u64 Ch(u64 x,u64 y,u64 z) { return (x & y) ^ (~x & z); }
static u64 Maj(u64 x,u64 y,u64 z) { return (x & y) ^ (x & z) ^ (y & z); }
static u64 Sigma0(u64 x) { return R(x,28) ^ R(x,34) ^ R(x,39); }
static u64 Sigma1(u64 x) { return R(x,14) ^ R(x,18) ^ R(x,41); }
static u64 sigma0(u64 x) { return R(x, 1) ^ R(x, 8) ^ (x >> 7); }
static u64 sigma1(u64 x) { return R(x,19) ^ R(x,61) ^ (x >> 6); }

static const u64 K[80] =
{
  0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
  0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
  0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
  0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
  0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
  0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
  0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
  0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
  0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
  0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
  0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
  0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
  0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
  0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
  0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
  0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
  0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
  0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
  0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
  0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

static int crypto_hashblocks(u8 *x,const u8 *m,u64 n)
{
  u64 z[8],b[8],a[8],w[16],t;
  int i,j;

  FOR(i,8) z[i] = a[i] = dl64(x + 8 * i);

  while (n >= 128) {
    FOR(i,16) w[i] = dl64(m + 8 * i);

    FOR(i,80) {
      FOR(j,8) b[j] = a[j];
      t = a[7] + Sigma1(a[4]) + Ch(a[4],a[5],a[6]) + K[i] + w[i%16];
      b[7] = t + Sigma0(a[0]) + Maj(a[0],a[1],a[2]);
      b[3] += t;
      FOR(j,8) a[(j+1)%8] = b[j];
      if (i%16 == 15)
        FOR(j,16)
          w[j] += w[(j+9)%16] + sigma0(w[(j+1)%16]) + sigma1(w[(j+14)%16]);
    }

    FOR(i,8) { a[i] += z[i]; z[i] = a[i]; }

    m += 128;
    n -= 128;
  }

  FOR(i,8) ts64(x+8*i,z[i]);

  return n;
}

static const u8 iv[64] = {
  0x6a,0x09,0xe6,0x67,0xf3,0xbc,0xc9,0x08,
  0xbb,0x67,0xae,0x85,0x84,0xca,0xa7,0x3b,
  0x3c,0x6e,0xf3,0x72,0xfe,0x94,0xf8,0x2b,
  0xa5,0x4f,0xf5,0x3a,0x5f,0x1d,0x36,0xf1,
  0x51,0x0e,0x52,0x7f,0xad,0xe6,0x82,0xd1,
  0x9b,0x05,0x68,0x8c,0x2b,0x3e,0x6c,0x1f,
  0x1f,0x83,0xd9,0xab,0xfb,0x41,0xbd,0x6b,
  0x5b,0xe0,0xcd,0x19,0x13,0x7e,0x21,0x79
};

static int crypto_hash(u8 *out,const u8 *m,u64 n)
{
  u8 h[64],x[256];
  u64 i,b = n;

  FOR(i,64) h[i] = iv[i];

  crypto_hashblocks(h,m,n);
  m += n;
  n &= 127;
  m -= n;

  FOR(i,256) x[i] = 0;
  FOR(i,n) x[i] = m[i];
  x[n] = 128;

  n = 256-128*(n<112);
  x[n-9] = b >> 61;
  ts64(x+n-8,b<<3);
  crypto_hashblocks(h,x,n);

  FOR(i,64) out[i] = h[i];

  return 0;
}

sv add(gf p[4],gf q[4])
{
  gf a,b,c,d,t,e,f,g,h;

  Z(a, p[1], p[0]);
  Z(t, q[1], q[0]);
  M(a, a, t);
  A(b, p[0], p[1]);
  A(t, q[0], q[1]);
  M(b, b, t);
  M(c, p[3], q[3]);
  M(c, c, D2);
  M(d, p[2], q[2]);
  A(d, d, d);
  Z(e, b, a);
  Z(f, d, c);
  A(g, d, c);
  A(h, b, a);

  M(p[0], e, f);
  M(p[1], h, g);
  M(p[2], g, f);
  M(p[3], e, h);
}

sv cswap(gf p[4],gf q[4],u8 b)
{
  int i;
  FOR(i,4)
    sel25519(p[i],q[i],b);
}

sv pack(u8 *r,gf p[4])
{
  gf tx, ty, zi;
  inv25519(zi, p[2]);
  M(tx, p[0], zi);
  M(ty, p[1], zi);
  pack25519(r, ty);
  r[31] ^= par25519(tx) << 7;
}

sv scalarmult(gf p[4],gf q[4],const u8 *s)
{
  int i;
  set25519(p[0],gf0);
  set25519(p[1],gf1);
  set25519(p[2],gf1);
  set25519(p[3],gf0);
  for (i = 255;i >= 0;--i) {
    u8 b = (s[i/8]>>(i&7))&1;
    cswap(p,q,b);
    add(q,p);
    add(p,p);
    cswap(p,q,b);
  }
}

sv scalarbase(gf p[4],const u8 *s)
{
  gf q[4];
  set25519(q[0],X);
  set25519(q[1],Y);
  set25519(q[2],gf1);
  M(q[3],X,Y);
  scalarmult(p,q,s);
}

static const u64 L[32] = {0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10};

sv modL(u8 *r,i64 x[64])
{
  i64 carry,i,j;
  for (i = 63;i >= 32;--i) {
    carry = 0;
    for (j = i - 32;j < i - 12;++j) {
      x[j] += carry - 16 * x[i] * L[j - (i - 32)];
      carry = (x[j] + 128) >> 8;
      x[j] -= carry << 8;
    }
    x[j] += carry;
    x[i] = 0;
  }
  carry = 0;
  FOR(j,32) {
    x[j] += carry - (x[31] >> 4) * L[j];
    carry = x[j] >> 8;
    x[j] &= 255;
  }
  FOR(j,32) x[j] -= carry * L[j];
  FOR(i,32) {
    x[i+1] += x[i] >> 8;
    r[i] = x[i] & 255;
  }
}

sv reduce(u8 *r)
{
  i64 x[64],i;
  FOR(i,64) x[i] = (u64) r[i];
  FOR(i,64) r[i] = 0;
  modL(r,x);
}

static int unpackneg(gf r[4],const u8 p[32])
{
  gf t, chk, num, den, den2, den4, den6;
  set25519(r[2],gf1);
  unpack25519(r[1],p);
  S(num,r[1]);
  M(den,num,D);
  Z(num,num,r[2]);
  A(den,r[2],den);

  S(den2,den);
  S(den4,den2);
  M(den6,den4,den2);
  M(t,den6,num);
  M(t,t,den);

  pow2523(t,t);
  M(t,t,num);
  M(t,t,den);
  M(t,t,den);
  M(r[0],t,den);

  S(chk,r[0]);
  M(chk,chk,den);
  if (neq25519(chk, num)) M(r[0],r[0],I);

  S(chk,r[0]);
  M(chk,chk,den);
  if (neq25519(chk, num)) return -1;

  if (par25519(r[0]) == (p[31]>>7)) Z(r[0],gf0,r[0]);

  M(r[3],r[0],r[1]);
  return 0;
}

static int crypto_sign_open(u8 *m,u64 *mlen,const u8 *sm,u64 n,const u8 *pk)
{
  int i;
  u8 t[32],h[64];
  gf p[4],q[4];

  *mlen = -1;
  if (n < 64) return -1;

  if (unpackneg(q,pk)) return -1;

  FOR(i,n) m[i] = sm[i];
  FOR(i,32) m[i+32] = pk[i];
  crypto_hash(h,m,n);
  reduce(h);
  scalarmult(p,q,h);

  scalarbase(q,sm + 32);
  add(p,q);
  pack(t,p);

  n -= 64;
  if (crypto_verify_32(sm, t)) {
    FOR(i,n) m[i] = 0;
    return -1;
  }

  FOR(i,n) m[i] = sm[i + 64];
  *mlen = n;
  return 0;
}

#undef FOR
#undef sv
#if defined(_MSC_VER)
#pragma warning(pop)
#endif
}} // namespace (anon)::nacl

// ===========================================================================
//  Small utilities: base64 decode, hex, randomness, SHA-512 wrapper.
// ===========================================================================
namespace {

bool base64Decode(const std::string& in, std::string& out) {
    static int T[256];
    static bool init = false;
    if (!init) {
        for (int i = 0; i < 256; ++i) T[i] = -1;
        const char* a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for (int i = 0; i < 64; ++i) T[(unsigned char)a[i]] = i;
        init = true;
    }
    out.clear();
    int val = 0, bits = -8;
    for (unsigned char ch : in) {
        if (ch == '=' || ch == '\r' || ch == '\n' || ch == ' ' || ch == '\t') continue;
        int d = T[ch];
        if (d < 0) return false;
        val = (val << 6) | d;
        bits += 6;
        if (bits >= 0) { out.push_back(static_cast<char>((val >> bits) & 0xFF)); bits -= 8; }
    }
    return true;
}

// Cryptographically-strong random bytes via the OS CSPRNG.
bool randomBytes(unsigned char* buf, size_t n) {
    return BCryptGenRandom(nullptr, buf, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
}

std::string toHex(const unsigned char* buf, size_t n) {
    static const char* hx = "0123456789abcdef";
    std::string s;
    s.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) { s.push_back(hx[buf[i] >> 4]); s.push_back(hx[buf[i] & 0xF]); }
    return s;
}

std::string sha512Hex(const std::string& in) {
    unsigned char out[64];
    nacl::crypto_hash(out, (const nacl::u8*)in.data(), in.size());
    return toHex(out, 64);
}

// Verify an Ed25519 detached signature (base64) over `body` using the server's
// public key (base64, 32 raw bytes). This is the trust anchor of the SDK.
bool verifySignature(const std::string& body, const std::string& sigB64, const std::string& pubB64) {
    std::string sig, pk;
    if (!base64Decode(sigB64, sig) || !base64Decode(pubB64, pk)) return false;
    if (sig.size() != 64 || pk.size() != 32) return false;
    std::string sm;
    sm.reserve(64 + body.size());
    sm.append(sig);
    sm.append(body);
    std::vector<unsigned char> m(sm.size() + 1);
    unsigned long long mlen = 0;
    int r = nacl::crypto_sign_open(m.data(), &mlen,
                                   (const nacl::u8*)sm.data(), (nacl::u64)sm.size(),
                                   (const nacl::u8*)pk.data());
    return r == 0;
}

std::string jsonEscape(const std::string& s) {
    std::string o;
    o.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"':  o += "\\\""; break;
            case '\\': o += "\\\\"; break;
            case '\b': o += "\\b";  break;
            case '\f': o += "\\f";  break;
            case '\n': o += "\\n";  break;
            case '\r': o += "\\r";  break;
            case '\t': o += "\\t";  break;
            default:
                if (c < 0x20) { char b[8]; sprintf_s(b, "\\u%04x", c); o += b; }
                else o.push_back((char)c);
        }
    }
    return o;
}

// ===========================================================================
//  Minimal, correct JSON parser (object/array/string/number/bool/null).
// ===========================================================================
struct JVal {
    enum Type { NUL, BOOL, NUM, STR, ARR, OBJ } type = NUL;
    bool        b = false;
    double      num = 0;
    std::string str;
    std::vector<JVal> arr;
    std::vector<std::pair<std::string, JVal>> obj;

    const JVal* find(const char* key) const {
        if (type != OBJ) return nullptr;
        for (auto& kv : obj) if (kv.first == key) return &kv.second;
        return nullptr;
    }
    bool        asBool()  const { return type == BOOL && b; }
    std::string asStr()   const { return type == STR ? str : std::string(); }
};

struct JParser {
    const char* p;
    const char* end;
    bool ok = true;

    void ws() { while (p < end && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')) ++p; }

    JVal parse() { ws(); JVal v = value(); ws(); return v; }

    JVal value() {
        ws();
        if (p >= end) { ok = false; return {}; }
        switch (*p) {
            case '{': return object();
            case '[': return array();
            case '"': { JVal v; v.type = JVal::STR; v.str = string(); return v; }
            case 't': return lit("true", JVal::BOOL, true);
            case 'f': return lit("false", JVal::BOOL, false);
            case 'n': return lit("null", JVal::NUL, false);
            default:  return number();
        }
    }

    JVal lit(const char* word, JVal::Type t, bool bv) {
        size_t n = 0; while (word[n]) ++n;
        if ((size_t)(end - p) < n || memcmp(p, word, n) != 0) { ok = false; return {}; }
        p += n;
        JVal v; v.type = t; v.b = bv; return v;
    }

    JVal number() {
        const char* s = p;
        while (p < end && (*p == '-' || *p == '+' || *p == '.' || *p == 'e' || *p == 'E' ||
                           (*p >= '0' && *p <= '9'))) ++p;
        if (p == s) { ok = false; return {}; }
        JVal v; v.type = JVal::NUM;
        v.num = strtod(std::string(s, p).c_str(), nullptr);
        return v;
    }

    std::string string() {
        std::string out;
        if (p >= end || *p != '"') { ok = false; return out; }
        ++p;
        while (p < end && *p != '"') {
            char c = *p++;
            if (c == '\\') {
                if (p >= end) { ok = false; break; }
                char e = *p++;
                switch (e) {
                    case '"':  out.push_back('"');  break;
                    case '\\': out.push_back('\\'); break;
                    case '/':  out.push_back('/');  break;
                    case 'b':  out.push_back('\b'); break;
                    case 'f':  out.push_back('\f'); break;
                    case 'n':  out.push_back('\n'); break;
                    case 'r':  out.push_back('\r'); break;
                    case 't':  out.push_back('\t'); break;
                    case 'u': {
                        if (end - p < 4) { ok = false; break; }
                        unsigned code = 0;
                        for (int i = 0; i < 4; ++i) {
                            char h = *p++;
                            code <<= 4;
                            if (h >= '0' && h <= '9') code |= h - '0';
                            else if (h >= 'a' && h <= 'f') code |= h - 'a' + 10;
                            else if (h >= 'A' && h <= 'F') code |= h - 'A' + 10;
                            else { ok = false; }
                        }
                        // Encode BMP code point as UTF-8 (server text is ASCII in practice).
                        if (code < 0x80) out.push_back((char)code);
                        else if (code < 0x800) {
                            out.push_back((char)(0xC0 | (code >> 6)));
                            out.push_back((char)(0x80 | (code & 0x3F)));
                        } else {
                            out.push_back((char)(0xE0 | (code >> 12)));
                            out.push_back((char)(0x80 | ((code >> 6) & 0x3F)));
                            out.push_back((char)(0x80 | (code & 0x3F)));
                        }
                        break;
                    }
                    default: ok = false; break;
                }
            } else {
                out.push_back(c);
            }
        }
        if (p >= end || *p != '"') { ok = false; return out; }
        ++p;
        return out;
    }

    JVal object() {
        JVal v; v.type = JVal::OBJ;
        ++p; ws();
        if (p < end && *p == '}') { ++p; return v; }
        while (p < end) {
            ws();
            std::string key = string();
            if (!ok) return v;
            ws();
            if (p >= end || *p != ':') { ok = false; return v; }
            ++p;
            JVal val = value();
            if (!ok) return v;
            v.obj.emplace_back(std::move(key), std::move(val));
            ws();
            if (p < end && *p == ',') { ++p; continue; }
            if (p < end && *p == '}') { ++p; return v; }
            ok = false; return v;
        }
        ok = false; return v;
    }

    JVal array() {
        JVal v; v.type = JVal::ARR;
        ++p; ws();
        if (p < end && *p == ']') { ++p; return v; }
        while (p < end) {
            JVal val = value();
            if (!ok) return v;
            v.arr.push_back(std::move(val));
            ws();
            if (p < end && *p == ',') { ++p; continue; }
            if (p < end && *p == ']') { ++p; return v; }
            ok = false; return v;
        }
        ok = false; return v;
    }
};

bool parseJson(const std::string& text, JVal& out) {
    JParser jp{ text.data(), text.data() + text.size() };
    out = jp.parse();
    return jp.ok;
}

// ===========================================================================
//  Anti-tamper: debugger / instrumentation checks (indicators, not proof).
// ===========================================================================
bool debuggerPresent() {
    if (IsDebuggerPresent()) return true;
    BOOL remote = FALSE;
    if (CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote) && remote) return true;
#if defined(_M_X64)
    const BYTE* peb = (const BYTE*)__readgsqword(0x60);
    if (peb) {
        if (peb[0x02]) return true;                                  // PEB.BeingDebugged
        DWORD ntGlobalFlag = *(const DWORD*)(peb + 0xBC);
        if (ntGlobalFlag & 0x70) return true;                        // heap debug flags
    }
#endif
    return false;
}

// ===========================================================================
//  HWID: a stable per-machine fingerprint (MachineGuid + system volume serial),
//  hashed so the raw identifiers never leave the device in the clear.
// ===========================================================================
std::string machineGuid() {
    char buf[256]; DWORD len = sizeof(buf);
    LSTATUS st = RegGetValueA(HKEY_LOCAL_MACHINE,
        "SOFTWARE\\Microsoft\\Cryptography", "MachineGuid",
        RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, nullptr, buf, &len);
    if (st == ERROR_SUCCESS && len > 1) return std::string(buf, len - 1);
    return std::string();
}

std::string systemVolumeSerial() {
    char winDir[MAX_PATH]; UINT n = GetSystemWindowsDirectoryA(winDir, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return std::string();
    char root[4] = { winDir[0], ':', '\\', 0 };                      // e.g. "C:\"
    DWORD serial = 0;
    if (!GetVolumeInformationA(root, nullptr, 0, &serial, nullptr, nullptr, nullptr, 0)) return std::string();
    char b[16]; sprintf_s(b, "%08lx", serial);
    return std::string(b);
}

std::string computeHwid() {
    std::string guid = machineGuid();
    std::string vol  = systemVolumeSerial();
    std::string name;
    { char c[MAX_COMPUTERNAME_LENGTH + 1]; DWORD l = sizeof(c);
      if (GetComputerNameA(c, &l)) name.assign(c, l); }
    // Salted so the value is specific to Keyward and not reusable elsewhere.
    std::string material = KW_OBF("kw-hwid-v1|") + guid + "|" + vol + "|" + name;
    return sha512Hex(material).substr(0, 64);                         // 64 hex chars (within 8-256)
}

// ===========================================================================
//  HTTP transport (WinHTTP). HTTPS by default with full certificate checks.
// ===========================================================================
std::wstring widen(const std::string& s) {
    if (s.empty()) return std::wstring();
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring w(n, 0);
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), &w[0], n);
    return w;
}

std::string narrow(const wchar_t* w, int len) {
    if (len <= 0) return std::string();
    int n = WideCharToMultiByte(CP_UTF8, 0, w, len, nullptr, 0, nullptr, nullptr);
    std::string s(n, 0);
    WideCharToMultiByte(CP_UTF8, 0, w, len, &s[0], n, nullptr, nullptr);
    return s;
}

struct HttpResult {
    bool        reached = false;     // did we get an HTTP response at all
    std::string body;
    std::string signature;           // X-Signature header, or empty
};

HttpResult httpPostJson(const std::string& url, const std::string& json) {
    HttpResult out;

    std::wstring wurl = widen(url);
    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256] = {0}, path[2048] = {0};
    uc.lpszHostName = host; uc.dwHostNameLength = 256;
    uc.lpszUrlPath = path;  uc.dwUrlPathLength = 2048;
    if (!WinHttpCrackUrl(wurl.c_str(), 0, 0, &uc)) return out;

    bool https = (uc.nScheme == INTERNET_SCHEME_HTTPS);
    INTERNET_PORT port = uc.nPort ? uc.nPort : (https ? INTERNET_DEFAULT_HTTPS_PORT : INTERNET_DEFAULT_HTTP_PORT);

    HINTERNET hSession = WinHttpOpen(L"Keyward/1.0 (Windows)",
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) return out;
    WinHttpSetTimeouts(hSession, 8000, 8000, 15000, 15000);

    HINTERNET hConnect = WinHttpConnect(hSession, host, port, 0);
    if (!hConnect) { WinHttpCloseHandle(hSession); return out; }

    DWORD flags = https ? WINHTTP_FLAG_SECURE : 0;
    HINTERNET hRequest = WinHttpOpenRequest(hConnect, L"POST", path, nullptr,
        WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (!hRequest) { WinHttpCloseHandle(hConnect); WinHttpCloseHandle(hSession); return out; }

    const wchar_t* ctype = L"Content-Type: application/json\r\n";
    BOOL sent = WinHttpSendRequest(hRequest, ctype, (DWORD)-1L,
        (LPVOID)json.data(), (DWORD)json.size(), (DWORD)json.size(), 0);

    if (sent && WinHttpReceiveResponse(hRequest, nullptr)) {
        out.reached = true;

        // X-Signature response header
        DWORD sz = 0;
        WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_CUSTOM, L"X-Signature",
            WINHTTP_NO_OUTPUT_BUFFER, &sz, WINHTTP_NO_HEADER_INDEX);
        if (GetLastError() == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
            std::wstring hv(sz / sizeof(wchar_t), 0);
            if (WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_CUSTOM, L"X-Signature",
                    &hv[0], &sz, WINHTTP_NO_HEADER_INDEX)) {
                while (!hv.empty() && hv.back() == 0) hv.pop_back();
                out.signature = narrow(hv.c_str(), (int)hv.size());
            }
        }

        // Body
        DWORD avail = 0;
        do {
            avail = 0;
            if (!WinHttpQueryDataAvailable(hRequest, &avail)) break;
            if (!avail) break;
            std::vector<char> chunk(avail);
            DWORD read = 0;
            if (!WinHttpReadData(hRequest, chunk.data(), avail, &read) || read == 0) break;
            out.body.append(chunk.data(), read);
        } while (avail > 0);
    }

    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    return out;
}

// ===========================================================================
//  One signed, replay-protected request to the client API.
// ===========================================================================
struct CallResult {
    bool        success = false;
    bool        verified = false;    // response carried a valid signature for OUR nonce
    std::string code;
    std::string message;
    JVal        data;
};

CallResult doCall(const std::string& op, const std::string& bodyFields) {
    CallResult r;

    unsigned char nb[16];
    if (!randomBytes(nb, sizeof(nb))) { r.code = "INTERNAL"; r.message = "RNG unavailable"; return r; }
    std::string nonce = toHex(nb, sizeof(nb));
    long long ts = (long long)time(nullptr);

    char tsbuf[32]; sprintf_s(tsbuf, "%lld", ts);
    std::string appId = KW_OBF(KEYWARD_APP_ID);
    std::string json = "{\"app_id\":\"" + jsonEscape(appId) + "\",\"timestamp\":" + tsbuf +
                       ",\"nonce\":\"" + nonce + "\"" + bodyFields + "}";
    keyward::protect::wipe(appId);

    std::string base = KW_OBF(KEYWARD_BASE_URL);
    std::string url = base + "/api/v1/client/" + op;
    keyward::protect::wipe(base);

    HttpResult http = httpPostJson(url, json);
    if (!http.reached) { r.code = "NETWORK"; r.message = "Could not reach the license server."; return r; }

    std::string pub = KW_OBF(KEYWARD_PUBLIC_KEY);
    bool verified = !http.signature.empty() && verifySignature(http.body, http.signature, pub);
    keyward::protect::wipe(pub);

    JVal body;
    if (!parseJson(http.body, body) || body.type != JVal::OBJ) {
        r.code = "BAD_RESPONSE"; r.message = "The license server returned an unexpected response.";
        return r;
    }

    const JVal* jnonce  = body.find("nonce");
    const JVal* jok     = body.find("success");
    const JVal* jcode   = body.find("code");
    const JVal* jmsg    = body.find("message");

    if (verified && (!jnonce || jnonce->asStr() != nonce)) verified = false;  // must answer THIS request
    r.verified = verified;
    r.code    = jcode ? jcode->asStr() : std::string("ERROR");
    r.message = jmsg  ? jmsg->asStr()  : std::string();

    bool success = jok && jok->asBool();
    // A "success" we could not cryptographically verify is NOT trusted.
    if (success && !verified) { r.success = false; r.code = "SIGNATURE_INVALID";
        r.message = "The server's response could not be verified."; return r; }

    r.success = success;
    if (success) { const JVal* d = body.find("data"); if (d) r.data = *d; }
    return r;
}

// Friendly, user-safe message for a server/transport code.
std::string messageFor(const std::string& code, const std::string& serverMsg) {
    if (code == "KEY_INVALID")         return "Invalid license key.";
    if (code == "KEY_EXPIRED")         return "Your license has expired.";
    if (code == "KEY_PAUSED")          return "This license is currently paused.";
    if (code == "KEY_BANNED")          return "This license has been banned.";
    if (code == "KEY_REVOKED")         return "This license has been revoked.";
    if (code == "KEY_IN_USE")          return "This license key is already in use on another account.";
    if (code == "HWID_MISMATCH")       return "This license is locked to another device - you can't use this key here.";
    if (code == "HWID_REQUIRED")       return "A device identifier is required for this license.";
    if (code == "RATE_LIMITED")        return "Too many attempts - please wait a moment and try again.";
    if (code == "VERSION_UNSUPPORTED") return "This version is no longer supported - please update the application.";
    if (code == "APP_DISABLED")        return "This application has been disabled.";
    if (code == "APP_NOT_FOUND")       return "This application is not recognised by the server.";
    if (code == "SIGNATURE_INVALID")   return "The server's response could not be verified.";
    if (code == "NETWORK")             return "Could not reach the license server.";
    if (code == "BAD_RESPONSE")        return "The license server returned an unexpected response.";
    if (!serverMsg.empty())            return serverMsg;
    return "License verification failed (" + code + ").";
}

#ifdef KEYWARD_SELFTEST
// Offline verification of the portable core (crypto, base64, JSON) against
// vectors produced by the server's own signing scheme. Not shipped.
int selftest(const char* vectorsPath) {
    std::ifstream f(vectorsPath, std::ios::binary);
    if (!f) { std::printf("cannot open %s\n", vectorsPath); return 2; }
    std::string text((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    JVal v;
    if (!parseJson(text, v) || v.type != JVal::OBJ) { std::printf("FAIL: parse vectors\n"); return 2; }
    std::string pub = v.find("pub")->asStr();
    std::string sig = v.find("sig")->asStr();
    std::string body = v.find("body")->asStr();

    int fails = 0;
    auto expect = [&](const char* name, bool cond) {
        std::printf("%-40s %s\n", name, cond ? "PASS" : "FAIL");
        if (!cond) ++fails;
    };

    std::string rawPub, rawSig;
    expect("base64 pub decodes to 32 bytes", base64Decode(pub, rawPub) && rawPub.size() == 32);
    expect("base64 sig decodes to 64 bytes", base64Decode(sig, rawSig) && rawSig.size() == 64);

    expect("valid signature verifies", verifySignature(body, sig, pub));
    expect("tampered body is rejected", !verifySignature(body + " ", sig, pub));
    expect("tampered signature is rejected", !verifySignature(body, "A" + sig.substr(1), pub));
    { std::string badPub = pub; badPub[0] = (badPub[0] == 'A' ? 'B' : 'A');
      expect("wrong public key is rejected", !verifySignature(body, sig, badPub)); }

    JVal b;
    expect("response body parses", parseJson(body, b) && b.type == JVal::OBJ);
    const JVal* data = b.find("data");
    const JVal* lic  = data ? data->find("license") : nullptr;
    expect("data.license.plan == pro", lic && lic->find("plan") && lic->find("plan")->asStr() == "pro");
    expect("data.license.expires_at is a number",
           lic && lic->find("expires_at") && lic->find("expires_at")->type == JVal::NUM);
    expect("top-level nonce readable",
           b.find("nonce") && b.find("nonce")->asStr() == "00112233445566778899aabbccddeeff");

    std::printf("\n%s (%d failure%s)\n", fails ? "SELFTEST FAILED" : "SELFTEST PASSED",
                fails, fails == 1 ? "" : "s");
    return fails ? 1 : 0;
}
#endif

} // anonymous namespace

#ifdef KEYWARD_SELFTEST
int main(int argc, char** argv) {
    return selftest(argc > 1 ? argv[1] : "vectors.json");
}
#endif

// ===========================================================================
//  Public API
// ===========================================================================
namespace keyward {

std::string Result::expiry_string() const {
    if (lifetime)       return "Never (lifetime license)";
    if (expires_at <= 0) return "Unknown";
    std::time_t t = (std::time_t)expires_at;
    std::tm tmv{};
    localtime_s(&tmv, &t);
    char buf[64];
    std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tmv);
    return std::string(buf);
}

std::string Result::remaining_string() const {
    if (lifetime || expires_at <= 0) return "";
    long long secs = expires_at - (long long)time(nullptr);
    if (secs <= 0)        return "expired";
    if (secs < 3600)      return "in " + std::to_string(secs / 60)    + " minutes";
    if (secs < 86400)     return "in " + std::to_string(secs / 3600)  + " hours";
    return "in " + std::to_string(secs / 86400) + " days";
}

Result authenticate(const std::string& license_key, const std::string& hwid_override) {
    Result out;

    // Anti-tamper: refuse to produce a "valid" result under a debugger. This is
    // an indicator only; the signature check below is the real guarantee.
    if (debuggerPresent()) {
        out.code = "TAMPER";
        out.message = "License verification could not be completed.";
        return out;
    }

    std::string hwid = hwid_override.empty() ? computeHwid() : hwid_override;

    // 1) Handshake -> session token.
    std::string integrity = KW_OBF(KEYWARD_INTEGRITY);
    std::string initFields = ",\"version\":\"" + jsonEscape(std::string(KW_OBF(KEYWARD_VERSION))) + "\"";
    if (!integrity.empty()) initFields += ",\"integrity\":\"" + jsonEscape(integrity) + "\"";
    protect::wipe(integrity);

    CallResult init = doCall("init", initFields);
    if (!init.success) {
        out.code = init.code;
        out.message = messageFor(init.code, init.message);
        out.signed_response = init.verified;
        return out;
    }
    const JVal* tok = init.data.find("session_token");
    std::string session = tok ? tok->asStr() : std::string();
    if (session.empty()) {
        out.code = "BAD_RESPONSE";
        out.message = messageFor("BAD_RESPONSE", "");
        return out;
    }

    // 2) Validate the key + bind/verify this device.
    std::string licFields =
        ",\"session_token\":\"" + jsonEscape(session) + "\"" +
        ",\"license_key\":\""   + jsonEscape(license_key) + "\"" +
        ",\"hwid\":\""          + jsonEscape(hwid) + "\"";
    CallResult lic = doCall("license", licFields);

    protect::wipe(session);
    protect::wipe(hwid);

    out.signed_response = lic.verified;
    out.code = lic.code;

    if (!lic.success) {
        // Wrong key, expired, paused, banned, revoked, or wrong device
        // (HWID_MISMATCH) all land here as valid=false with a short message.
        out.valid = false;
        out.message = messageFor(lic.code, lic.message);
        return out;
    }

    // Success: fill in licence details for display.
    out.valid = true;
    out.message = "License valid.";
    if (const JVal* L = lic.data.find("license")) {
        if (const JVal* pl = L->find("plan"))      out.plan = pl->asStr();
        if (const JVal* lt = L->find("lifetime"))  out.lifetime = lt->asBool();
        if (const JVal* ex = L->find("expires_at"))
            if (ex->type == JVal::NUM) out.expires_at = (long long)ex->num;
        if (out.expires_at <= 0 && !out.lifetime) {
            // expires_at null but not flagged lifetime -> treat as lifetime per server contract
            if (const JVal* lt = L->find("expires_at"); lt && lt->type == JVal::NUL) out.lifetime = true;
        }
    }
    return out;
}

Result authenticate(const std::string& license_key) {
    return authenticate(license_key, std::string());
}

} // namespace keyward
