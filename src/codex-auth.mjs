import { base64ToBytes, bytesToBase64, randomHex } from "./bytes.mjs";
import { USER_AGENT } from "./constants.mjs";
import { Storage, fetch } from "./deps.mjs";
import { log } from "./log.mjs";

/**
 * ChatGPT 订阅（Codex OAuth）本地鉴权与自动续期。
 *
 * 全程在手机代理工具（Surge / Loon / Quantumult X / Stash / Shadowrocket）本地完成，不依赖外部网关服务器，
 * 也不使用 Node / 浏览器专有的全局对象（如 crypto、URL、URLSearchParams、TextEncoder），保证在所有脚本引擎沙盒中一致运行。
 */

export const CODEX_CLIENT_ID = "app_EMoamEEZ73f0CkXaXp7hrann";
export const CODEX_BASE_URL = "https://chatgpt.com/backend-api/codex";
export const CODEX_USAGE_URL = "https://chatgpt.com/backend-api/wham/usage";
export const CODEX_CLIENT_VERSION = "0.178.0";
export const CODEX_DEFAULT_MODELS = ["gpt-6-astra", "gpt-6-luna", "gpt-6.1-sol", "gpt-6.1-terra", "gpt-6.2-astra", "gpt-6.2-sol", "gpt-6.3-astra"];

export const AUTH_ORIGIN = "https://auth.openai.com";
export const OAUTH_AUTHORIZE_URL = `${AUTH_ORIGIN}/oauth/authorize`;
export const OAUTH_TOKEN_URL = `${AUTH_ORIGIN}/oauth/token`;
export const DEVICE_USERCODE_URL = `${AUTH_ORIGIN}/api/accounts/deviceauth/usercode`;
export const DEVICE_TOKEN_URL = `${AUTH_ORIGIN}/api/accounts/deviceauth/token`;
export const DEVICE_VERIFY_URL = `${AUTH_ORIGIN}/codex/device`;
export const DEVICE_CALLBACK_URI = `${AUTH_ORIGIN}/deviceauth/callback`;
export const PKCE_CALLBACK_URI = "http://localhost:1455/auth/callback";

const STORAGE_KEY = "SiriLLMCodexAuth";
/** 提前 2 分钟续期访问令牌，避免请求途中刚好过期 */
const REFRESH_AHEAD_MS = 2 * 60 * 1000;
/** 待完成的授权会话（设备码 / PKCE）最长保留 15 分钟 */
const PENDING_TTL_MS = 15 * 60 * 1000;
/** 没有 exp 字段的访问令牌默认按 55 分钟缓存 */
const DEFAULT_TOKEN_TTL_MS = 55 * 60 * 1000;

const PLAN_LABELS = {
	plus: "Plus",
	pro: "Pro",
	prolite: "Pro",
	team: "Team",
	business: "Business",
	enterprise: "Enterprise",
	edu: "Edu",
	free: "Free",
	go: "Go",
};

/**
 * 把套餐代码整理成可读的名称。
 * @param {string|undefined} raw 原始 plan_type
 * @returns {string} 如 Plus、Pro；为空时返回空串
 */
export function formatPlan(raw) {
	const key = String(raw ?? "")
		.trim()
		.toLowerCase();
	if (!key) return "";
	return PLAN_LABELS[key] ?? `${key[0].toUpperCase()}${key.slice(1)}`;
}

/** 字符串转 UTF-8 字节（纯 ES 实现，不依赖 TextEncoder） */
export function utf8ToBytes(text) {
	const encoded = encodeURIComponent(String(text));
	const out = [];
	for (let i = 0; i < encoded.length; i++) {
		if (encoded[i] === "%") {
			out.push(Number.parseInt(encoded.slice(i + 1, i + 3), 16));
			i += 2;
		} else {
			out.push(encoded.charCodeAt(i));
		}
	}
	return new Uint8Array(out);
}

/** UTF-8 字节还原成字符串（纯 ES 实现，不依赖 TextDecoder） */
export function bytesToUtf8(bytes) {
	let hex = "";
	for (let i = 0; i < bytes.length; i++) hex += `%${bytes[i].toString(16).padStart(2, "0")}`;
	try {
		return decodeURIComponent(hex);
	} catch {
		return String.fromCharCode(...bytes);
	}
}

/** Base64URL 编码（无补位 `=`） */
export const toBase64Url = bytes => bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

const K256 = new Uint32Array([
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const rotr = (x, n) => (x >>> n) | (x << (32 - n));

/**
 * 纯 ES2022 SHA-256（FIPS 180-4），供 PKCE code_challenge（S256）使用。
 * @param {Uint8Array} message 输入字节
 * @returns {Uint8Array} 32 字节摘要
 */
export function sha256(message) {
	const bitLen = message.length * 8;
	const total = Math.ceil((message.length + 9) / 64) * 64;
	const padded = new Uint8Array(total);
	padded.set(message);
	padded[message.length] = 0x80;
	const hi = Math.floor(bitLen / 0x100000000);
	const lo = bitLen >>> 0;
	padded[total - 8] = (hi >>> 24) & 0xff;
	padded[total - 7] = (hi >>> 16) & 0xff;
	padded[total - 6] = (hi >>> 8) & 0xff;
	padded[total - 5] = hi & 0xff;
	padded[total - 4] = (lo >>> 24) & 0xff;
	padded[total - 3] = (lo >>> 16) & 0xff;
	padded[total - 2] = (lo >>> 8) & 0xff;
	padded[total - 1] = lo & 0xff;

	const H = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
	const W = new Uint32Array(64);

	for (let offset = 0; offset < total; offset += 64) {
		for (let i = 0; i < 16; i++) {
			const j = offset + i * 4;
			W[i] = ((padded[j] << 24) | (padded[j + 1] << 16) | (padded[j + 2] << 8) | padded[j + 3]) >>> 0;
		}
		for (let i = 16; i < 64; i++) {
			const s0 = rotr(W[i - 15], 7) ^ rotr(W[i - 15], 18) ^ (W[i - 15] >>> 3);
			const s1 = rotr(W[i - 2], 17) ^ rotr(W[i - 2], 19) ^ (W[i - 2] >>> 10);
			W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
		}
		let [a, b, c, d, e, f, g, h] = H;
		for (let i = 0; i < 64; i++) {
			const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
			const ch = (e & f) ^ (~e & g);
			const temp1 = (h + S1 + ch + K256[i] + W[i]) >>> 0;
			const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
			const maj = (a & b) ^ (a & c) ^ (b & c);
			const temp2 = (S0 + maj) >>> 0;
			h = g;
			g = f;
			f = e;
			e = (d + temp1) >>> 0;
			d = c;
			c = b;
			b = a;
			a = (temp1 + temp2) >>> 0;
		}
		H[0] = (H[0] + a) >>> 0;
		H[1] = (H[1] + b) >>> 0;
		H[2] = (H[2] + c) >>> 0;
		H[3] = (H[3] + d) >>> 0;
		H[4] = (H[4] + e) >>> 0;
		H[5] = (H[5] + f) >>> 0;
		H[6] = (H[6] + g) >>> 0;
		H[7] = (H[7] + h) >>> 0;
	}

	const digest = new Uint8Array(32);
	for (let i = 0; i < 8; i++) {
		digest[i * 4] = (H[i] >>> 24) & 0xff;
		digest[i * 4 + 1] = (H[i] >>> 16) & 0xff;
		digest[i * 4 + 2] = (H[i] >>> 8) & 0xff;
		digest[i * 4 + 3] = H[i] & 0xff;
	}
	return digest;
}

/** 构造 x-www-form-urlencoded 文本（不依赖 URLSearchParams） */
export const encodeForm = params =>
	Object.entries(params)
		.filter(([, value]) => value !== undefined && value !== null && value !== "")
		.map(([key, value]) => `${encodeURIComponent(key)}=${encodeURIComponent(String(value))}`)
		.join("&");

/** 从回调地址或查询串里提取参数（不依赖 URL / URLSearchParams） */
export function parseQuery(raw) {
	const text = String(raw ?? "").trim();
	const queryMatch = /\?([^#]*)/.exec(text);
	const query = queryMatch ? queryMatch[1] : text.replace(/^[?#]/, "");
	const out = {};
	for (const piece of query.split("&")) {
		if (!piece) continue;
		const cut = piece.indexOf("=");
		const rawKey = cut >= 0 ? piece.slice(0, cut) : piece;
		const rawVal = cut >= 0 ? piece.slice(cut + 1) : "";
		try {
			const key = decodeURIComponent(rawKey.replace(/\+/g, " ")).trim();
			if (key) out[key] = decodeURIComponent(rawVal.replace(/\+/g, " "));
		} catch {
			// 忽略损坏的编码片段
		}
	}
	return out;
}

/**
 * 解析 JWT 载荷里的账号 ID、邮箱、订阅套餐和过期时间。不是合法 JWT 时返回空对象。
 * @param {string|undefined} token JWT 字符串
 * @returns {{isJwt:boolean,accountId?:string,email?:string,plan?:string,expiresAt?:number}} 提取出的信息
 */
export function parseJwtClaims(token) {
	if (typeof token !== "string") return { isJwt: false };
	const parts = token.trim().split(".");
	if (parts.length !== 3 || !parts[1]) return { isJwt: false };
	try {
		const claims = JSON.parse(bytesToUtf8(base64ToBytes(parts[1])));
		if (!claims || typeof claims !== "object") return { isJwt: false };
		const auth = claims["https://api.openai.com/auth"] ?? {};
		const profile = claims["https://api.openai.com/profile"] ?? {};
		const accountId = String(auth.chatgpt_account_id ?? claims.chatgpt_account_id ?? "").trim();
		const plan = String(auth.chatgpt_plan_type ?? claims.chatgpt_plan_type ?? "").trim();
		const email = String(claims.email ?? profile.email ?? "").trim();
		const expiresAt = typeof claims.exp === "number" && Number.isFinite(claims.exp) ? claims.exp * 1000 : undefined;
		return {
			isJwt: true,
			...(accountId && { accountId }),
			...(email && { email }),
			...(plan && { plan }),
			...(expiresAt && { expiresAt }),
		};
	} catch {
		return { isJwt: false };
	}
}

/** 非敏感的短哈希指纹，用于识别模块参数里的 CodexKey 是否更换过 */
function seedHash(text) {
	let hash = 5381;
	for (let i = 0; i < text.length; i++) hash = ((hash << 5) + hash + text.charCodeAt(i)) | 0;
	return (hash >>> 0).toString(16);
}

/** 读取本地保存的 ChatGPT 订阅鉴权信息 */
export function readCodexStore() {
	const data = Storage.getItem(STORAGE_KEY, {});
	return data && typeof data === "object" && !Array.isArray(data) ? data : {};
}

function writeCodexStore(next) {
	const clean = Object.fromEntries(Object.entries(next).filter(([, value]) => value !== undefined && value !== null && value !== ""));
	if (Object.keys(clean).length > 0) Storage.setItem(STORAGE_KEY, clean);
	else Storage.removeItem(STORAGE_KEY);
	return clean;
}

/** 退出登录并清除所有本地保存的 ChatGPT 订阅令牌（包括未完成的设备码 / PKCE 状态） */
export function clearCodexAuth() {
	Storage.removeItem(STORAGE_KEY);
}

/**
 * Codex 请求必须附带的协议头（如果提取到了工作区 / 账户 ID，一并附上 ChatGPT-Account-Id）。
 * @param {string|undefined} accountId 账户或组织工作区 ID
 * @returns {Record<string, string>} 请求头
 */
export const codexHeaders = accountId => ({
	"OpenAI-Beta": "responses=experimental",
	originator: "codex_cli_rs",
	...(accountId ? { "ChatGPT-Account-Id": accountId } : {}),
});

/** 遮蔽账户 ID，只显示头尾，避免在界面上暴露完整内部标识 */
const maskId = id => (id.length > 10 ? `${id.slice(0, 4)}…${id.slice(-4)}` : id);

/**
 * 判断当前是否已有可用的 ChatGPT 订阅凭证（面板 OAuth 登录，或在 CodexKey 里填了令牌）。
 * @param {Record<string, string>} [args] 当前合并后的参数
 * @returns {{ready:boolean,source:"oauth"|"key"|"",accessToken:string,refreshToken:string,accountId:string,email:string,plan:string,expiresAt:number}} 内部凭证摘要
 */
export function resolveCodexAuth(args = {}) {
	const store = readCodexStore();
	const argKey = String(args.CodexKey ?? "")
		.trim()
		.replace(/^Bearer\s+/i, "");
	const hasOauth = store.source !== "seed" && Boolean(store.accessToken || store.refreshToken);
	if (hasOauth) {
		return {
			ready: true,
			source: "oauth",
			accessToken: String(store.accessToken ?? ""),
			refreshToken: String(store.refreshToken ?? ""),
			accountId: String(store.accountId ?? ""),
			email: String(store.email ?? ""),
			plan: String(store.plan ?? ""),
			expiresAt: Number(store.expiresAt) || 0,
		};
	}
	if (argKey) {
		const hash = seedHash(argKey);
		if (store.source === "seed" && store.seed === hash && (store.accessToken || store.refreshToken)) {
			return {
				ready: true,
				source: "key",
				accessToken: String(store.accessToken ?? ""),
				refreshToken: String(store.refreshToken || argKey),
				accountId: String(store.accountId ?? ""),
				email: String(store.email ?? ""),
				plan: String(store.plan ?? ""),
				expiresAt: Number(store.expiresAt) || 0,
			};
		}
		const claims = parseJwtClaims(argKey);
		return {
			ready: true,
			source: "key",
			accessToken: claims.isJwt ? argKey : "",
			refreshToken: claims.isJwt ? "" : argKey,
			accountId: claims.accountId ?? "",
			email: claims.email ?? "",
			plan: claims.plan ?? "",
			expiresAt: claims.expiresAt ?? 0,
		};
	}
	return { ready: false, source: "", accessToken: "", refreshToken: "", accountId: "", email: "", plan: "", expiresAt: 0 };
}

/**
 * 给设置面板前端用的订阅状态（绝不包含任何令牌或 code_verifier）。
 * @param {Record<string, string>} [args] 当前生效的参数
 * @param {number} [now] 当前时间戳
 * @returns {{connected:boolean,source:""|"oauth"|"key",email:string,plan:string,accountHint:string,pending:null|{kind:"device"|"pkce",userCode?:string,verifyUrl?:string,authorizeUrl?:string,interval?:number}}} 前端可见状态
 */
export function describeCodexAuth(args = {}, now = Date.now()) {
	const auth = resolveCodexAuth(args);
	const store = readCodexStore();
	const rawPending = store.pending;
	let pending = null;
	if (rawPending && typeof rawPending === "object" && now - (Number(rawPending.createdAt) || 0) < PENDING_TTL_MS) {
		if (rawPending.kind === "device" && rawPending.userCode) {
			pending = { kind: "device", userCode: String(rawPending.userCode), verifyUrl: DEVICE_VERIFY_URL, interval: Number(rawPending.interval) || 5 };
		} else if (rawPending.kind === "pkce" && rawPending.authorizeUrl) {
			pending = { kind: "pkce", authorizeUrl: String(rawPending.authorizeUrl) };
		}
	}
	return {
		connected: auth.ready,
		source: auth.source,
		email: auth.email,
		plan: formatPlan(auth.plan),
		accountHint: auth.accountId ? maskId(auth.accountId) : "",
		pending,
	};
}

function readOAuthError(status, body) {
	try {
		const json = JSON.parse(body);
		const detail = json.error_description ?? (typeof json.error === "string" ? json.error : json.error?.message) ?? json.message ?? "";
		if (detail) return `OAuth 返回 ${status}：${String(detail).replace(/\s+/g, " ").slice(0, 180)}`;
	} catch {
		// 非 JSON 原文截短提示
	}
	const brief = String(body ?? "")
		.replace(/\s+/g, " ")
		.trim()
		.slice(0, 140);
	return `OAuth 返回 ${status}${brief ? `：${brief}` : ""}`;
}

function saveTokenBundle(tokens, { existing = {}, source = "oauth", seed } = {}, now = Date.now()) {
	const accessToken = String(tokens.access_token ?? existing.accessToken ?? "").trim();
	const refreshToken = String(tokens.refresh_token ?? existing.refreshToken ?? "").trim();
	const idClaims = parseJwtClaims(tokens.id_token);
	const accessClaims = parseJwtClaims(accessToken);
	const expiresInSec = Number(tokens.expires_in);
	const expiresAt =
		accessClaims.expiresAt ??
		(Number.isFinite(expiresInSec) && expiresInSec > 0 ? now + expiresInSec * 1000 : existing.expiresAt || now + DEFAULT_TOKEN_TTL_MS);
	const accountId = String(tokens.account_id ?? accessClaims.accountId ?? idClaims.accountId ?? existing.accountId ?? "").trim();
	const email = String(idClaims.email ?? accessClaims.email ?? existing.email ?? "").trim();
	const plan = String(accessClaims.plan ?? idClaims.plan ?? existing.plan ?? "").trim();

	return writeCodexStore({
		source,
		...(seed && { seed }),
		accessToken,
		refreshToken,
		expiresAt,
		accountId,
		email,
		plan,
		updatedAt: now,
	});
}

/**
 * 调用 `https://auth.openai.com/oauth/token` 换取或刷新令牌。
 * @param {Record<string, string>} form 表单字段
 * @param {{policy?:string,timeout?:number}} [options] 代理策略与超时
 * @returns {Promise<object>} 服务端返回的令牌 JSON
 */
async function postOAuthToken(form, { policy, timeout = 15 } = {}) {
	let response;
	try {
		response = await fetch({
			url: OAUTH_TOKEN_URL,
			method: "POST",
			headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json", "User-Agent": USER_AGENT },
			body: encodeForm(form),
			timeout,
			...(policy && { policy }),
		});
	} catch (error) {
		throw new Error(`连不上 OpenAI 登录服务：${error?.message ?? error}`);
	}
	const body = typeof response.body === "string" ? response.body : "";
	if (response.status < 200 || response.status >= 300) throw new Error(readOAuthError(response.status, body));
	let json;
	try {
		json = JSON.parse(body);
	} catch {
		throw new Error("OpenAI 登录服务返回的不是 JSON，可能被网络或防护拦截了。");
	}
	if (!json?.access_token) throw new Error("OpenAI 登录服务没有返回 access_token。");
	return json;
}

/**
 * 第一种登录方式（推荐）：发起设备授权码登录（Device Code Flow）。
 * 手机上无需启动本地回调端口，拿到一次性授权码后打开 auth.openai.com/codex/device 输入即可。
 * @param {{policy?:string,timeout?:number}} [options] 代理策略与超时
 * @returns {Promise<{userCode:string,verifyUrl:string,interval:number}>} 授权码与验证网址
 */
export async function startCodexDevice({ policy, timeout = 15 } = {}) {
	let response;
	try {
		response = await fetch({
			url: DEVICE_USERCODE_URL,
			method: "POST",
			headers: { "Content-Type": "application/json", Accept: "application/json", "User-Agent": USER_AGENT },
			body: JSON.stringify({ client_id: CODEX_CLIENT_ID }),
			timeout,
			...(policy && { policy }),
		});
	} catch (error) {
		throw new Error(`连不上 OpenAI 设备授权服务：${error?.message ?? error}`);
	}
	const body = typeof response.body === "string" ? response.body : "";
	if (response.status < 200 || response.status >= 300) {
		if (response.status === 403) throw new Error("账号未开启设备码登录，请改用下方「网页授权」或先在 ChatGPT 安全设置里开启。");
		throw new Error(readOAuthError(response.status, body));
	}
	let json;
	try {
		json = JSON.parse(body);
	} catch {
		throw new Error("设备授权返回的不是 JSON。");
	}
	const deviceAuthId = String(json?.device_auth_id ?? "").trim();
	const userCode = String(json?.user_code ?? json?.usercode ?? "").trim();
	const interval = Math.max(3, Number.parseInt(String(json?.interval ?? "5"), 10) || 5);
	if (!deviceAuthId || !userCode) throw new Error("未拿到有效的设备授权码。");

	const current = readCodexStore();
	writeCodexStore({ ...current, pending: { kind: "device", deviceAuthId, userCode, interval, createdAt: Date.now() } });
	return { userCode, verifyUrl: DEVICE_VERIFY_URL, interval };
}

/**
 * 检查设备码是否已在浏览器里确认授权；确认后自动换取并保存正式令牌。
 * @param {{policy?:string,timeout?:number}} [options] 代理策略与超时
 * @returns {Promise<{completed:boolean}>} completed 为 false 表示用户还没在网页上点确认
 */
export async function pollCodexDevice({ policy, timeout = 15 } = {}) {
	const store = readCodexStore();
	const pending = store.pending;
	if (!pending || pending.kind !== "device" || !pending.deviceAuthId || !pending.userCode) {
		throw new Error("请先点「获取设备码」。");
	}
	if (Date.now() - (Number(pending.createdAt) || 0) >= PENDING_TTL_MS) {
		writeCodexStore({ ...store, pending: undefined });
		throw new Error("设备码已过期，请重新获取。");
	}

	let response;
	try {
		response = await fetch({
			url: DEVICE_TOKEN_URL,
			method: "POST",
			headers: { "Content-Type": "application/json", Accept: "application/json", "User-Agent": USER_AGENT },
			body: JSON.stringify({ device_auth_id: pending.deviceAuthId, user_code: pending.userCode }),
			timeout,
			...(policy && { policy }),
		});
	} catch (error) {
		throw new Error(`查询设备授权状态失败：${error?.message ?? error}`);
	}
	const body = typeof response.body === "string" ? response.body : "";
	if (response.status === 403 || response.status === 404) return { completed: false };
	if (response.status === 400 && /pending|slow_down/i.test(body)) return { completed: false };
	if (response.status < 200 || response.status >= 300) throw new Error(readOAuthError(response.status, body));

	let json;
	try {
		json = JSON.parse(body);
	} catch {
		throw new Error("设备授权返回的内容不是 JSON。");
	}
	if (json?.access_token) {
		saveTokenBundle(json, { existing: store, source: "oauth" });
		log.info("ChatGPT 订阅设备码登录成功");
		return { completed: true };
	}
	const code = String(json?.authorization_code ?? "").trim();
	const verifier = String(json?.code_verifier ?? "").trim();
	if (!code || !verifier) return { completed: false };

	const tokens = await postOAuthToken(
		{
			grant_type: "authorization_code",
			code,
			redirect_uri: DEVICE_CALLBACK_URI,
			client_id: CODEX_CLIENT_ID,
			code_verifier: verifier,
		},
		{ policy, timeout },
	);
	saveTokenBundle(tokens, { existing: store, source: "oauth" });
	log.info("ChatGPT 订阅设备码登录成功");
	return { completed: true };
}

/**
 * 第二种登录方式：生成标准 OAuth PKCE 网页授权链接。
 * 用户在浏览器完成登录后会跳到 `http://localhost:1455/auth/callback?code=…`，把地址栏整段链接复制粘贴回来即可完成绑定。
 * @returns {{authorizeUrl:string}} 授权链接
 */
export function startCodexPkce() {
	const codeVerifier = `${randomHex(32)}${randomHex(16)}`;
	const codeChallenge = toBase64Url(sha256(utf8ToBytes(codeVerifier)));
	const state = randomHex(16);
	const query = encodeForm({
		response_type: "code",
		client_id: CODEX_CLIENT_ID,
		redirect_uri: PKCE_CALLBACK_URI,
		scope: "openid profile email offline_access",
		code_challenge: codeChallenge,
		code_challenge_method: "S256",
		id_token_add_organizations: "true",
		codex_cli_simplified_flow: "true",
		state,
		originator: "codex_cli_rs",
	});
	const authorizeUrl = `${OAUTH_AUTHORIZE_URL}?${query}`;
	const current = readCodexStore();
	writeCodexStore({ ...current, pending: { kind: "pkce", codeVerifier, state, authorizeUrl, createdAt: Date.now() } });
	return { authorizeUrl };
}

/**
 * 完成粘贴式绑定：自动识别三种输入 ——
 * 1. PKCE 授权回调链接（`http://localhost:1455/auth/callback?code=…&state=…`）
 * 2. Codex CLI 的 `auth.json` 内容（含 `tokens.refresh_token` 或顶层 `refresh_token` / `access_token`）
 * 3. 单独的一串 `refresh_token` 或 JWT `access_token`
 * @param {string} rawInput 用户粘贴的内容
 * @param {{policy?:string,timeout?:number}} [options] 代理策略与超时
 * @returns {Promise<void>} 成功写入本地存储后结束
 */
export async function importCodexAuth(rawInput, { policy, timeout = 15 } = {}) {
	const text = String(rawInput ?? "").trim();
	if (!text) throw new Error("请先粘贴回调地址、Refresh Token 或 auth.json 内容。");
	const store = readCodexStore();

	// 1. JSON 格式（~/.codex/auth.json 或代理导出的令牌 JSON）
	if (text.startsWith("{")) {
		let parsed;
		try {
			parsed = JSON.parse(text);
		} catch {
			throw new Error("粘贴的 JSON 格式有误，请检查是否复制完整。");
		}
		const bucket = parsed?.tokens && typeof parsed.tokens === "object" ? parsed.tokens : parsed;
		const refreshToken = String(bucket?.refresh_token ?? bucket?.refreshToken ?? "").trim();
		const accessToken = String(bucket?.access_token ?? bucket?.accessToken ?? "").trim();
		const idToken = String(bucket?.id_token ?? bucket?.idToken ?? "").trim();
		const accountId = String(bucket?.account_id ?? bucket?.accountId ?? "").trim();
		if (!refreshToken && !accessToken) throw new Error("JSON 里没有找到 refresh_token 或 access_token。");
		const claims = parseJwtClaims(accessToken);
		const freshEnough = accessToken && claims.isJwt && (!claims.expiresAt || claims.expiresAt - Date.now() > REFRESH_AHEAD_MS);
		if (refreshToken && !freshEnough) {
			const refreshed = await postOAuthToken({ grant_type: "refresh_token", refresh_token: refreshToken, client_id: CODEX_CLIENT_ID }, { policy, timeout });
			saveTokenBundle({ ...refreshed, ...(accountId && !refreshed.account_id && { account_id: accountId }) }, { existing: { accountId }, source: "oauth" });
		} else {
			saveTokenBundle({ access_token: accessToken, refresh_token: refreshToken, id_token: idToken, account_id: accountId }, { source: "oauth" });
		}
		log.info("已导入 ChatGPT 订阅 JSON 凭证");
		return;
	}

	// 2. PKCE 回调链接（含 code= 参数）
	if (/^https?:\/\//i.test(text) || /(?:^|[?&])code=/.test(text) || /(?:^|[?&])error=/.test(text)) {
		const params = parseQuery(text);
		if (params.error) throw new Error(`授权被拒绝：${params.error_description || params.error}`);
		if (!params.code) throw new Error("回调链接里缺少 code 参数。");
		const pending = store.pending;
		if (!pending || pending.kind !== "pkce" || !pending.codeVerifier) {
			throw new Error("请先点「网页授权」生成链接，再粘贴回调地址。");
		}
		if (Date.now() - (Number(pending.createdAt) || 0) >= PENDING_TTL_MS) {
			writeCodexStore({ ...store, pending: undefined });
			throw new Error("授权会话已过期，请重新生成链接。");
		}
		if (params.state && pending.state && params.state !== pending.state) {
			throw new Error("回调 state 不匹配，请用最新生成的授权链接。");
		}
		const tokens = await postOAuthToken(
			{
				grant_type: "authorization_code",
				code: params.code,
				redirect_uri: PKCE_CALLBACK_URI,
				client_id: CODEX_CLIENT_ID,
				code_verifier: pending.codeVerifier,
			},
			{ policy, timeout },
		);
		saveTokenBundle(tokens, { existing: store, source: "oauth" });
		log.info("ChatGPT 订阅网页授权登录成功");
		return;
	}

	// 3. 单独的令牌（JWT access_token 或 refresh_token）
	const clean = text.replace(/^Bearer\s+/i, "").trim();
	if (/\s/.test(clean)) throw new Error("内容含空白字符，不是有效的回调链接或令牌。");
	const claims = parseJwtClaims(clean);
	if (claims.isJwt) {
		if (claims.expiresAt && claims.expiresAt <= Date.now()) throw new Error("Access Token 已过期，请改贴 Refresh Token。");
		saveTokenBundle({ access_token: clean }, { source: "oauth" });
		log.info("已保存 ChatGPT 订阅令牌");
		return;
	}
	const refreshed = await postOAuthToken({ grant_type: "refresh_token", refresh_token: clean, client_id: CODEX_CLIENT_ID }, { policy, timeout });
	saveTokenBundle({ refresh_token: clean, ...refreshed }, { source: "oauth" });
	log.info("已通过 Refresh Token 登录 ChatGPT 订阅");
}

/**
 * 确保配置里拥有未过期的 ChatGPT 订阅 `access_token` 与对应的请求头。
 * 未过期时直接走本地缓存，零额外请求；即将过期或强制刷新时自动用 `refresh_token` 续期并写回存储。
 * @param {object} cfg resolveConfig 的配置对象
 * @param {{force?:boolean,timeout?:number,now?:number}} [options] force 为 true 时忽略有效期强制续期
 * @returns {Promise<object>} 补齐最新 key、accountId 与 Codex 专用请求头后的配置
 */
export async function ensureCodexConfig(cfg, { force = false, timeout = 15, now = Date.now() } = {}) {
	if (cfg.provider !== "codex") return cfg;
	const store = readCodexStore();
	const hasOauth = store.source !== "seed" && Boolean(store.accessToken || store.refreshToken);
	const rawSeed = hasOauth ? "" : String(cfg.seedKey ?? cfg.key ?? "").trim();
	const hash = rawSeed ? seedHash(rawSeed) : "";

	let current = store;
	if (!hasOauth && rawSeed && (store.source !== "seed" || store.seed !== hash)) {
		const claims = parseJwtClaims(rawSeed);
		current = {
			source: "seed",
			seed: hash,
			accessToken: claims.isJwt ? rawSeed : "",
			refreshToken: claims.isJwt ? "" : rawSeed,
			accountId: claims.accountId ?? "",
			email: claims.email ?? "",
			plan: claims.plan ?? "",
			expiresAt: claims.expiresAt ?? 0,
		};
	}

	const validAccess = Boolean(current.accessToken) && !force && (!current.expiresAt || current.expiresAt - now > REFRESH_AHEAD_MS);
	if (validAccess) {
		return {
			...cfg,
			key: current.accessToken,
			accountId: current.accountId || cfg.accountId || "",
			headers: { ...cfg.headers, ...codexHeaders(current.accountId || cfg.accountId) },
		};
	}

	if (!current.refreshToken) {
		if (current.accessToken && !force) {
			return {
				...cfg,
				key: current.accessToken,
				accountId: current.accountId || cfg.accountId || "",
				headers: { ...cfg.headers, ...codexHeaders(current.accountId || cfg.accountId) },
			};
		}
		throw new Error("ChatGPT 订阅令牌已过期且没有 Refresh Token，请打开设置面板重新登录。");
	}

	const refreshed = await postOAuthToken(
		{
			grant_type: "refresh_token",
			refresh_token: current.refreshToken,
			client_id: CODEX_CLIENT_ID,
		},
		{ policy: cfg.policy, timeout: Math.min(Number(timeout) || 15, 15) },
	);
	const saved = saveTokenBundle(
		{ refresh_token: current.refreshToken, ...refreshed },
		{ existing: current, source: hasOauth ? "oauth" : "seed", ...(hash && { seed: hash }) },
		now,
	);
	log.info("ChatGPT 订阅令牌已自动续期");
	return {
		...cfg,
		key: saved.accessToken,
		accountId: saved.accountId || cfg.accountId || "",
		headers: { ...cfg.headers, ...codexHeaders(saved.accountId || cfg.accountId) },
	};
}
