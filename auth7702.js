/* ===== EIP-7702 授权请求构造（2026-12-24）=====
   作用：把「签一次授权」接到真实的钱包签名请求路径：按 EIP-7702 构造授权 [chainId, 委托合约地址, nonce]，
        算出要签的哈希 keccak256(0x05 || rlp(...))，并准备好向钱包发起的请求。
   2026-12-24：测试签名开关打开，点击确认授权会真正向已连接的钱包发起授权签名请求。
   本文件只请求钱包签名，不发送、不广播任何链上交易；签名结果只在本机显示。 */
(function () {
  const AUTH_REQUEST_ENABLED = true;
  // 已部署的委托合约地址（每条链一份）：Anubis 6714 = Delegate V4，Polygon 137 = Delegate V2。
  const DEPLOYED_DELEGATE = { 6714: "0xee23ed5c0f8bd1344547930c164dfef27c18bae0", 137: "0xbb932746e3a738ac503d505a4f018ca5368c9354" }; // v1.3.171: Anubis 6714 Delegate V4 / Polygon 137 Delegate V2
  const PLACEHOLDER_DELEGATE = "0x0000000000000000000000000000000000000000";

  // ---------- keccak256（紧凑实现，仅用于算授权哈希） ----------
  const RC = [1n, 0x8082n, 0x800000000000808an, 0x8000000080008000n, 0x808bn, 0x80000001n, 0x8000000080008081n, 0x8000000000008009n,
    0x8an, 0x88n, 0x80008009n, 0x8000000an, 0x8000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
    0x8000000000008002n, 0x8000000000000080n, 0x800an, 0x800000008000000an, 0x8000000080008081n, 0x8000000000008080n, 0x80000001n, 0x8000000080008008n];
  const ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]];
  const M64 = (1n << 64n) - 1n;
  const rotl = (x, n) => n === 0 ? x : ((x << BigInt(n)) | (x >> BigInt(64 - n))) & M64;
  function keccakF(s) {
    for (let r = 0; r < 24; r++) {
      const c = [0, 1, 2, 3, 4].map((x) => s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20]);
      const d = [0, 1, 2, 3, 4].map((x) => c[(x + 4) % 5] ^ rotl(c[(x + 1) % 5], 1));
      for (let i = 0; i < 25; i++) s[i] ^= d[i % 5];
      const b = new Array(25);
      for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl(s[x + 5 * y], ROT[x][y]);
      for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) s[x + 5 * y] = b[x + 5 * y] ^ ((~b[(x + 1) % 5 + 5 * y]) & M64 & b[(x + 2) % 5 + 5 * y]);
      s[0] ^= RC[r];
    }
  }
  function keccak256(bytes) {
    const rate = 136, s = new Array(25).fill(0n);
    const p = Array.from(bytes); p.push(0x01); while (p.length % rate !== 0) p.push(0); p[p.length - 1] |= 0x80;
    for (let off = 0; off < p.length; off += rate) {
      for (let i = 0; i < rate; i++) s[Math.floor(i / 8)] ^= BigInt(p[off + i]) << BigInt(8 * (i % 8));
      keccakF(s);
    }
    let out = "";
    for (let i = 0; i < 4; i++) { let v = s[i]; for (let j = 0; j < 8; j++) { out += Number((v >> BigInt(8 * j)) & 0xffn).toString(16).padStart(2, "0"); } }
    return "0x" + out;
  }

  // ---------- RLP ----------
  const hexBytes = (h) => { h = String(h).replace(/^0x/, ""); if (h.length % 2) h = "0" + h; const a = []; for (let i = 0; i < h.length; i += 2) a.push(parseInt(h.slice(i, i + 2), 16)); return a; };
  const toHex = (a) => "0x" + a.map((x) => x.toString(16).padStart(2, "0")).join("");
  function minBytes(n) { let h = BigInt(n).toString(16); if (h === "0") return []; if (h.length % 2) h = "0" + h; return hexBytes(h); }
  function rlpStr(b) {
    if (b.length === 1 && b[0] < 0x80) return b;
    if (b.length <= 55) return [0x80 + b.length].concat(b);
    const l = minBytes(b.length); return [0xb7 + l.length].concat(l, b);
  }
  function rlpList(items) {
    const body = [].concat(...items);
    if (body.length <= 55) return [0xc0 + body.length].concat(body);
    const l = minBytes(body.length); return [0xf7 + l.length].concat(l, body);
  }

  function chainForRobot(rid) { return String(rid || "").indexOf("robot_1_") === 0 ? 137 : 6714; }

  /** 构造 EIP-7702 授权（未签名） */
  function buildAuthorization(opts) {
    const chainId = Number(opts.chainId);
    const configured = DEPLOYED_DELEGATE[chainId] || "";
    const delegate = (opts.delegate || configured || PLACEHOLDER_DELEGATE).toLowerCase();
    const nonce = BigInt(opts.nonce || 0);
    const payload = [0x05].concat(rlpList([rlpStr(minBytes(chainId)), rlpStr(hexBytes(delegate)), rlpStr(minBytes(nonce))]));
    return {
      type: "eip-7702-authorization",
      chainId, chainIdHex: "0x" + chainId.toString(16),
      address: delegate,
      delegateDeployed: !!configured,
      nonce: nonce.toString(),
      authority: String(opts.authority || "").toLowerCase(),
      signingPayload: toHex(payload),
      signingHash: keccak256(payload),
    };
  }

  /** 准备好向钱包发起的签名请求（不发送）。不同钱包对 7702 授权的请求方法尚未统一，这里列出候选路径，真机逐家确认。 */
  function buildWalletRequest(auth) {
    return {
      candidates: [
        { note: "钱包内 DApp 浏览器 / 注入 provider：请求账户签名授权哈希（是否被钱包接受：待真机实测）", method: "eth_sign", params: [auth.authority, auth.signingHash] },
        { note: "部分钱包的实验性 7702 授权方法（名称未标准化：待真机实测）", method: "wallet_signAuthorization", params: [{ chainId: auth.chainIdHex, address: auth.address, nonce: "0x" + BigInt(auth.nonce).toString(16) }] },
      ],
    };
  }

  const RPC = { 137: "https://polygon-bor-rpc.publicnode.com", 6714: "https://rpc2.anubispace.org" };

  /** 只读查询地址在该链上的交易次数，作为授权 nonce。 */
  async function readNonce(chainId, addr) {
    const url = RPC[Number(chainId)];
    if (!url) throw new Error("不支持的链 " + chainId);
    const res = await fetch(url, { method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_getTransactionCount", params: [addr, "latest"] }) });
    const j = await res.json();
    if (!j || j.result === undefined) throw new Error("读取交易次数失败");
    return BigInt(j.result);
  }

  /** 真实签名入口（测试版）。只向钱包请求授权签名，不发送交易。 */
  async function requestSignature(provider, auth) {
    if (!AUTH_REQUEST_ENABLED) return { sent: false, reason: "签名开关关闭", prepared: buildWalletRequest(auth) };
    if (!provider || typeof provider.request !== "function") return { sent: false, noProvider: true, reason: "当前页面里没有检测到钱包，请在钱包的内置浏览器里打开本页面后再点确认授权。" };
    const tries = [
      { method: "wallet_signAuthorization", params: [{ chainId: auth.chainIdHex, address: auth.address, nonce: "0x" + BigInt(auth.nonce).toString(16) }] },
      { method: "eth_sign", params: [auth.authority, auth.signingHash] },
    ];
    const errors = [];
    for (const t of tries) {
      try {
        const result = await provider.request(t);
        return { sent: true, method: t.method, result };
      } catch (e) {
        const code = e && (e.code !== undefined ? e.code : "");
        const msg = (e && e.message) || String(e);
        errors.push({ method: t.method, code, msg });
        // 用户在钱包里点了拒绝：停止，不再换别的方式
        if (code === 4001 || /reject|denied|cancel|拒绝|取消/i.test(msg)) return { sent: true, rejected: true, method: t.method, errors };
      }
    }
    return { sent: true, failed: true, errors };
  }

  // 自检：keccak256("") 应为 c5d24601...a470
  const selfTest = keccak256([]) === "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470";

  window.Awake7702 = { buildAuthorization, buildWalletRequest, requestSignature, readNonce, chainForRobot, keccak256, enabled: AUTH_REQUEST_ENABLED, selfTest, deployedDelegate: DEPLOYED_DELEGATE };
})();
