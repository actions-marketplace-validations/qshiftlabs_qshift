package source

import (
	"strings"
	"testing"
)

func TestFuncNames(t *testing.T) {
	cases := []struct {
		lang, src string
		want      map[int]string //line number from 1 to function name, "" outside
	}{
		{"go", "package x\n\nvar k = 1\n\nfunc (s *S) generate(n int) error {\n\tif n > 0 {\n\t\tk := rsa.GenerateKey(r, 2048)\n\t}\n\treturn nil\n}\n\nvar m = map[string]int{\"a\": 1}\n",
			map[int]string{3: "", 7: "S.generate", 9: "S.generate", 12: "m"}},
		{"go", "var allowed = []jose.SignatureAlgorithm{\n\tjose.RS256,\n}\n\nvar (\n\tkem = hpke.DHKEM(ecdh.X25519())\n\tdigests = map[string]crypto.Hash{\n\t\t\"md5\": crypto.MD5,\n\t}\n)\n\nfunc f() {\n\tx = []int{\n\t\t1,\n\t}\n}\n",
			map[int]string{2: "allowed", 6: "", 8: "digests", 14: "f"}},
		{"swift", "struct K {\n    public init(backing: Key) {\n        let k = P256.Signing.PrivateKey()\n    }\n    required init?(coder: C) {\n    }\n    func sign() {\n    }\n}\n",
			map[int]string{1: "", 3: "K.init (line 2)", 5: "K.init (line 5)", 7: "sign", 9: ""}},
		{"go", "var algs = []jose.SignatureAlgorithm{jose.RS256}\n\nfunc New(\n\ta A,\n\tb B,\n\tc C,\n\td D,\n) (*X, error) {\n\tk := jose.SigningKey{Algorithm: jose.RS256}\n}\n",
			map[int]string{1: "algs", 9: "New"}},
		{"go", "func outer() {\n\tf := func() {\n\t\tx()\n\t}\n\ts := \"}\"\n\ty()\n}\n", map[int]string{3: "outer", 6: "outer"}},
		{"python", "import x\n\nclass A:\n    def sign(self, d):\n        return rsa.sign(d)\n\n    x = 1\n\ndef top(\n    a,\n):\n    hashlib.md5(a)\nprint(1)\n",
			map[int]string{5: "sign", 7: "", 12: "top", 13: ""}},
		{"java", "class A {\n  public byte[] hash(String s) throws Exception {\n    return MessageDigest.getInstance(\"MD5\").digest(s);\n  }\n  private static final String X = \"SHA1\";\n  public Key load(\n      String a,\n      int b) {\n    KeyPairGenerator.getInstance(\"RSA\");\n  }\n}\n",
			map[int]string{3: "hash", 5: "", 9: "load"}},
		{"java", "fun sign(data: ByteArray): ByteArray {\n    val s = Signature.getInstance(\"SHA256withRSA\")\n}\n", map[int]string{2: "sign"}},
		{"c", "static int\nmake_key(int bits)\n{\n    RSA_generate_key_ex(r, bits, e, NULL);\n    return 0;\n}\nint x = 1;\n",
			map[int]string{4: "make_key", 7: ""}},
		{"javascript", "export async function sign(d) {\n  return crypto.sign('sha1', d)\n}\nconst h = (x) => {\n  md5(x)\n}\nconst k = createHash('md5')\n",
			map[int]string{2: "sign", 5: "h", 7: ""}},
		{"ruby", "class A\n  def digest(x)\n    Digest::SHA1.hexdigest(x)\n  end\n  KEY = OpenSSL::PKey::RSA.new(2048)\n  def short = Digest::MD5.hexdigest('a')\nend\n",
			map[int]string{3: "digest", 5: "", 6: "short"}},
		{"rust", "pub fn keygen() -> Key {\n    let c = '{';\n    RsaPrivateKey::new(&mut rng, 2048)\n}\nstatic X: u8 = 1;\n", map[int]string{3: "keygen", 5: ""}},
		{"lua", "local function sign(d)\n  return rsa:sign(d)\nend\nlocal x = md5(1)\n", map[int]string{2: "sign", 4: ""}},
		{"lua", "local schema = {\n  alg = {\n    \"RS256\",\n  },\n}\nlocal function f()\n  local t = {\n    rsa = 1,\n  }\nend\nlocal y = 1\n", map[int]string{3: "schema", 8: "f", 11: ""}},
		{"erlang", "-module(a).\nh(0) ->\n    crypto:hash(md5, a);\nh(N) ->\n    crypto:hash(sha, N).\n", map[int]string{3: "h", 5: "h"}},
		{"java", "class A {\n  void sign(byte[] b) {\n    x();\n  }\n  void sign(String s) {\n    y();\n  }\n}\n", map[int]string{3: "A.sign (line 2)", 6: "A.sign (line 5)"}},
		{"java", "data class Keys(val a: Int) {\n  fun make() = KeyPairGenerator.getInstance(\"RSA\")\n}\nobject F {\n  val k = KeyPairGenerator.getInstance(\"EC\")\n}\n", map[int]string{2: "make", 5: ""}},
		{"swift", "protocol P {\n  func sign()\n}\nstruct S {\n  let k = P256.Signing.PrivateKey()\n}\n", map[int]string{5: ""}},
		{"php", "interface I {\n  public function make();\n}\nclass C {\n  private $k = OPENSSL_KEYTYPE_RSA;\n}\n", map[int]string{5: ""}},
		{"lua", "local cfg = {\n  x = 1, -- {\n}\nlocal k = rsa.new()\n", map[int]string{2: "cfg", 4: ""}},
		{"swift", "class A {\n  class func make() {\n    a()\n  }\n}\nclass B {\n  class func make() {\n    b()\n  }\n}\n", map[int]string{3: "A.make", 8: "B.make"}},
		{"java", "enum class Alg {\n  X;\n  fun sign() {\n    a()\n  }\n}\nclass S {\n  fun sign() {\n    b()\n  }\n}\n", map[int]string{4: "Alg.sign", 9: "S.sign"}},
		{"c", "struct key;\nstatic struct key *load(void) {\n  a();\n}\n#else\nstatic int load(void) {\n  b();\n}\n", map[int]string{3: "load (line 2)", 7: "load (line 6)"}},
		{"rust", "impl<T: Into<Vec<u8>>> Signer for Wrapper<T> {\n    fn sign(&self) {\n        a();\n    }\n}\nimpl Other {\n    fn sign(&self) {\n        b();\n    }\n}\n", map[int]string{3: "Wrapper.sign", 8: "Other.sign"}},
		{"rust", "pub fn derive<D: Digest>(seed: &[u8; 32]) -> Key<D>\nwhere\n    D: Clone,\n{\n    rsa::new(1024)\n}\n", map[int]string{5: "derive"}},
		{"php", "class C\n{\n    public function split($s, $d = ';')\n    {\n        return md5($s);\n    }\n}\n", map[int]string{5: "split"}},
		{"java", "fun keyGen(): KeyPairGenerator =\n    KeyPairGenerator.getInstance(\"RSA\").apply {\n        initialize(1024)\n    }\nfun algs() = listOf(\n    \"RSA\",\n)\nval k = rsa()\n", map[int]string{3: "keyGen", 6: "algs", 8: ""}},
		{"java", "fun algs(): List<String> = listOf(\n    \"RSA\", // (\n    \"EC\",\n)\nval k = rsa()\n", map[int]string{2: "algs", 3: "algs", 6: ""}},
		{"csharp", "class C\n{\n    public string Join(string sep = \";\")\n    {\n        return MD5.HashData(b);\n    }\n}\n", map[int]string{5: "Join"}},
		{"javascript", "const f = (x) =>\n  new Promise((resolve) => {\n    md5(x)\n  })\nconst k = rsa()\n", map[int]string{3: "f", 5: ""}},
		{"javascript", "const g = (x) => md5(x)\nconst k = rsa()\n", map[int]string{1: "g", 2: ""}},
		{"lua", "local t = { --[[ list ]] \"RS256\" }\nlocal k = rsa.new()\n", map[int]string{1: "t", 2: ""}},
		{"c", "class A : public std::function<void(int)> {\n  void f() {\n    a();\n  }\n};\nclass B {\n  void f() {\n    b();\n  }\n};\n", map[int]string{3: "A.f", 8: "B.f"}},
		{"swift", "extension P256.Signing.PrivateKey: DigestSigner {\n  func signature() {\n    a()\n  }\n}\nextension P384.Signing.PrivateKey {\n  func signature() {\n    b()\n  }\n}\n", map[int]string{3: "P256.Signing.PrivateKey.signature", 8: "P384.Signing.PrivateKey.signature"}},
		{"ruby", "class DH\n  def generate\n    a\n  end\nend\nclass DSA\n  def generate\n    b\n  end\n  def other\n    c\n  end\nend\n", map[int]string{3: "DH.generate", 8: "DSA.generate", 11: "other"}},
		{"python", "class A:\n    def key(self):\n        a()\n\nclass B:\n    def key(self):\n        b()\n", map[int]string{3: "A.key", 7: "B.key"}},
		{"erlang", "-module(a).\nhash(X) ->\n    crypto:hash(md5, X).\nsign(Y) -> ok.\n", map[int]string{3: "hash", 4: "sign"}},
		{"shell", "make_key() {\n  openssl genrsa 2048\n}\nopenssl md5 f\n", map[int]string{2: "make_key", 4: ""}},
		{"dart", "List<Digest> digests(List<int> b) => List.of([md5, sha1]);\nfinal k = md5;\n", map[int]string{1: "digests", 2: ""}},
		{"dart", "Map<String, List<int>> algs() {\n  return {'md5': md5};\n}\n@override\nFuture<Uint8List> sign(Uint8List d) async {\n  rsa();\n}\nStream<int> keys() async* {\n  yield 1;\n}\n", map[int]string{2: "algs", 6: "sign", 9: "keys"}},
		{"dart", "List<Hash> algs() => [\n  md5,\n  sha1,\n];\nT pick<T>(T a) => a;\nfinal x = 1;\n", map[int]string{2: "algs", 3: "algs", 5: "pick", 6: ""}},
		{"dart", "class Hmac {\n  factory Hmac.sha1() {\n    return Hmac(Sha1());\n  }\n  factory RsaPss.sha256({\n    int nonce = 32,\n  }) {\n    return RsaPss(\n      Sha256(),\n    );\n  }\n  FlutterHmac.sha1() : this(Sha1());\n  factory OAEP(AsymmetricBlockCipher engine,\n          [Uint8List? p]) =>\n      OAEP.withSHA1(engine, p);\n  static final c = Sha1();\n}\n",
			map[int]string{3: "Hmac.sha1", 9: "RsaPss.sha256", 12: "FlutterHmac.sha1", 15: "OAEP", 16: ""}},
		{"dart", "class R {\n  static final FactoryConfig c =\n      StaticFactoryConfig(Digest, 'MD4', () => MD4Digest());\n  R() : super(Endian.little, 4, 16);\n  static final d = Make(() => Sha1());\n}\n", map[int]string{3: "", 4: "R", 5: ""}},
		{"dart", "class K {\n  K(this.h) : super(Sha1()) {\n    x();\n  }\n  void f() {\n    final s = Foo(a);\n    g(Rsa(b));\n  }\n}\n", map[int]string{3: "K", 6: "f", 7: "f"}},
		{"dart", "String f(Alg a) {\n  return switch (a) {\n    case Rsa(bits) => 'rsa',\n    _ => md5(a),\n  };\n}\n", map[int]string{3: "f", 4: "f"}},
	}
	for _, c := range cases {
		lines := strings.Split(c.src, "\n")
		names := funcNames(c.lang, lines, commentLines(c.lang, lines))
		for ln, want := range c.want {
			if got := names[ln-1]; got != want {
				t.Errorf("%s line %d %q: got %q, want %q", c.lang, ln, lines[ln-1], got, want)
			}
		}
	}
}

func TestBareName(t *testing.T) {
	for in, want := range map[string]string{"generate": "generate", "S.generate": "generate", "init (line 12)": "init", "K.sign (line 3)": "sign", "M:sign": "sign", "": ""} {
		if got := bareName(in); got != want {
			t.Errorf("bareName(%q) = %q, want %q", in, got, want)
		}
	}
}
