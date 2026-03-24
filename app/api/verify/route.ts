import { NextRequest, NextResponse } from "next/server";
import crypto from "crypto";
import dns from "dns/promises";
import net from "net";
import { signExternalChallengeCode } from "@/lib/signing-keys";

const NAMESPACE = "lsposed";

interface GitHubKey {
  id: number;
  key: string;
}

interface VerifyResult {
  success: boolean;
  error?: string;
  errorType?: "signature_invalid" | "user_not_found" | "no_keys" | "signature_content_mismatch" | "unknown";
  details?: string;
  suggestion?: string;
  keyId?: number;
  keyType?: string;
  totalKeys?: number;
  callbackDelivered?: boolean;
  redirectUrl?: string;
}

interface VerifyRequestBody {
  username?: string;
  signature?: string;
  challenge?: string;
  externalChallengeCode?: string;
  callbackUrl?: string;
  redirectUrl?: string;
}

function parseHttpUrl(url?: string): URL | null {
  if (!url) {
    return null;
  }

  try {
    const parsed = new URL(url);
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      return parsed;
    }

    return null;
  } catch {
    return null;
  }
}

function isPrivateIpAddress(ip: string): boolean {
  const version = net.isIP(ip);
  if (version === 4) {
    const parts = ip.split(".").map((item) => Number(item));
    const [a, b] = parts;
    if (a === 10) return true;
    if (a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 0) return true;
    return false;
  }

  if (version === 6) {
    const normalized = ip.toLowerCase();
    return (
      normalized === "::1" ||
      normalized.startsWith("fc") ||
      normalized.startsWith("fd") ||
      normalized.startsWith("fe80:") ||
      normalized === "::"
    );
  }

  return false;
}

function isAllowedByHostAllowList(hostname: string): boolean {
  const raw = process.env.EXTERNAL_CALLBACK_ALLOWED_HOSTS?.trim();
  if (!raw) {
    return true;
  }

  const allowedHosts = raw
    .split(",")
    .map((item) => item.trim().toLowerCase())
    .filter(Boolean);

  const host = hostname.toLowerCase();
  return allowedHosts.some((allowed) => host === allowed || host.endsWith(`.${allowed}`));
}

function extractHostnameFromHeaderValue(value: string): string {
  const first = value.split(",")[0]?.trim() ?? "";
  if (!first) {
    return "";
  }

  if (first.startsWith("[")) {
    const closeIndex = first.indexOf("]");
    if (closeIndex > 0) {
      return first.slice(1, closeIndex).toLowerCase();
    }
  }

  const lastColonIndex = first.lastIndexOf(":");
  const hasSingleColon = first.indexOf(":") === lastColonIndex;
  if (lastColonIndex > 0 && hasSingleColon) {
    return first.slice(0, lastColonIndex).toLowerCase();
  }

  return first.toLowerCase();
}

function isLocalOrPrivateHost(hostname: string): boolean {
  const host = hostname.trim().toLowerCase();
  if (!host) {
    return false;
  }

  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local")) {
    return true;
  }

  if (net.isIP(host)) {
    return isPrivateIpAddress(host);
  }

  return false;
}

function shouldSkipExternalCallbackValidation(request: NextRequest): boolean {
  const xForwardedHost = request.headers.get("x-forwarded-host");
  if (xForwardedHost && isLocalOrPrivateHost(extractHostnameFromHeaderValue(xForwardedHost))) {
    return true;
  }

  const host = request.headers.get("host");
  if (host && isLocalOrPrivateHost(extractHostnameFromHeaderValue(host))) {
    return true;
  }

  return isLocalOrPrivateHost(request.nextUrl.hostname);
}

async function isSafeExternalCallbackUrl(url: URL): Promise<boolean> {
  const host = url.hostname.toLowerCase();
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local")) {
    return false;
  }

  if (!isAllowedByHostAllowList(host)) {
    return false;
  }

  if (net.isIP(host)) {
    return !isPrivateIpAddress(host);
  }

  try {
    const records = await dns.lookup(host, { all: true, verbatim: true });
    if (records.length === 0) {
      return false;
    }

    return records.every((record) => !isPrivateIpAddress(record.address));
  } catch {
    return false;
  }
}

function appendChallengeCode(redirectUrl: string, challengeCode: string): string {
  const parsed = new URL(redirectUrl);
  parsed.searchParams.set("challengecode", challengeCode);
  return parsed.toString();
}

// 解析 SSH 签名
function parseSSHSignature(signature: string): { blob: Buffer; namespace: string; hashAlgo: string; publicKeyBlob: Buffer } | null {
  try {
    const lines = signature.trim().split("\n");
    const base64Content = lines
      .filter((line) => !line.startsWith("-----"))
      .join("");
    const blob = Buffer.from(base64Content, "base64");

    let offset = 0;

    const magic = blob.toString("utf8", offset, offset + 6);
    if (magic !== "SSHSIG") {
      return null;
    }
    offset += 6;

    const version = blob.readUInt32BE(offset);
    offset += 4;
    if (version !== 1) {
      return null;
    }

    // 读取公钥
    const pubkeyLen = blob.readUInt32BE(offset);
    offset += 4;
    const publicKeyBlob = blob.subarray(offset, offset + pubkeyLen);
    offset += pubkeyLen;

    // 读取 namespace
    const namespaceLen = blob.readUInt32BE(offset);
    offset += 4;
    const namespace = blob.toString("utf8", offset, offset + namespaceLen);
    offset += namespaceLen;

    // 跳过 reserved
    const reservedLen = blob.readUInt32BE(offset);
    offset += 4 + reservedLen;

    // 读取 hash 算法
    const hashAlgoLen = blob.readUInt32BE(offset);
    offset += 4;
    const hashAlgo = blob.toString("utf8", offset, offset + hashAlgoLen);

    return { blob, namespace, hashAlgo, publicKeyBlob };
  } catch {
    return null;
  }
}

// 获取密钥类型
function getKeyType(sshKey: string): string {
  const parts = sshKey.trim().split(" ");
  if (parts.length < 1) return "unknown";
  
  const typeMap: Record<string, string> = {
    "ssh-rsa": "RSA",
    "ssh-ed25519": "Ed25519",
    "ecdsa-sha2-nistp256": "ECDSA P-256",
    "ecdsa-sha2-nistp384": "ECDSA P-384",
    "ecdsa-sha2-nistp521": "ECDSA P-521",
  };
  
  return typeMap[parts[0]] || parts[0];
}

// DER 编码辅助函数：正确编码任意长度
function derLength(len: number): Buffer {
  if (len < 0x80) {
    return Buffer.from([len]);
  } else if (len < 0x100) {
    return Buffer.from([0x81, len]);
  } else if (len < 0x10000) {
    const b = Buffer.alloc(3);
    b[0] = 0x82;
    b.writeUInt16BE(len, 1);
    return b;
  } else {
    throw new Error('DER length too large');
  }
}

function derTag(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLength(content.length), content]);
}

function derInteger(data: Buffer): Buffer {
  // 若最高位为 1，需要在前面补 0x00 防止被解释为负数
  const needsPadding = (data[0] & 0x80) !== 0;
  const content = needsPadding ? Buffer.concat([Buffer.from([0x00]), data]) : data;
  return derTag(0x02, content);
}

// 将 SSH 公钥转换为 PEM 格式
function sshKeyToPEM(sshKey: string): string | null {
  try {
    const parts = sshKey.trim().split(" ");
    if (parts.length < 2) return null;

    const keyType = parts[0];
    const keyData = parts[1];
    const keyBuffer = Buffer.from(keyData, "base64");

    if (keyType === "ssh-rsa") {
      let offset = 0;
      const readString = () => {
        const len = keyBuffer.readUInt32BE(offset);
        offset += 4;
        const data = keyBuffer.subarray(offset, offset + len);
        offset += len;
        return data;
      };

      const type = readString().toString();
      if (type !== "ssh-rsa") return null;

      const e = readString();
      const n = readString();

      // RSA 公钥 PKCS#1 结构: SEQUENCE { INTEGER n, INTEGER e }
      const pkcs1Seq = derTag(0x30, Buffer.concat([derInteger(n), derInteger(e)]));

      // BIT STRING: 0x00 + pkcs1Seq
      const bitStringContent = Buffer.concat([Buffer.from([0x00]), pkcs1Seq]);
      const bitString = derTag(0x03, bitStringContent);

      // RSA OID: 1.2.840.113549.1.1.1 + NULL
      const rsaOid = Buffer.from([
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
        0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
      ]);

      // SubjectPublicKeyInfo SEQUENCE { AlgorithmIdentifier, BIT STRING }
      const spki = derTag(0x30, Buffer.concat([rsaOid, bitString]));

      const base64 = spki.toString("base64");
      const lines = base64.match(/.{1,64}/g) || [];
      return `-----BEGIN PUBLIC KEY-----\n${lines.join("\n")}\n-----END PUBLIC KEY-----`;
    } else if (keyType === "ssh-ed25519") {
      let offset = 0;
      const readString = () => {
        const len = keyBuffer.readUInt32BE(offset);
        offset += 4;
        const data = keyBuffer.subarray(offset, offset + len);
        offset += len;
        return data;
      };

      readString();
      const pubKey = readString();

      // Ed25519 AlgorithmIdentifier OID: 1.3.101.112
      const ed25519AlgId = Buffer.from([0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70]);
      // BIT STRING: 0x00 + pubKey
      const ed25519BitString = derTag(0x03, Buffer.concat([Buffer.from([0x00]), pubKey]));
      // SubjectPublicKeyInfo
      const ed25519Spki = derTag(0x30, Buffer.concat([ed25519AlgId, ed25519BitString]));

      const base64 = ed25519Spki.toString("base64");
      const lines = base64.match(/.{1,64}/g) || [];
      return `-----BEGIN PUBLIC KEY-----\n${lines.join("\n")}\n-----END PUBLIC KEY-----`;
    } else if (keyType.startsWith("ecdsa-sha2-")) {
      const curveName = keyType.replace("ecdsa-sha2-", "");

      let offset = 0;
      const readString = () => {
        const len = keyBuffer.readUInt32BE(offset);
        offset += 4;
        const data = keyBuffer.subarray(offset, offset + len);
        offset += len;
        return data;
      };

      readString();
      readString();
      const pubPoint = readString();

      let curveOid: Buffer;
      if (curveName === "nistp256") {
        curveOid = Buffer.from([0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]);
      } else if (curveName === "nistp384") {
        curveOid = Buffer.from([0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22]);
      } else if (curveName === "nistp521") {
        curveOid = Buffer.from([0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23]);
      } else {
        return null;
      }

      // EC OID: 1.2.840.10045.2.1
      const ecOid = Buffer.from([0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]);
      // AlgorithmIdentifier SEQUENCE { ecOid, curveOid }
      const algSeq = derTag(0x30, Buffer.concat([ecOid, curveOid]));
      // BIT STRING: 0x00 + pubPoint (uncompressed EC point)
      const ecBitString = derTag(0x03, Buffer.concat([Buffer.from([0x00]), pubPoint]));
      // SubjectPublicKeyInfo
      const ecSpki = derTag(0x30, Buffer.concat([algSeq, ecBitString]));

      const base64 = ecSpki.toString("base64");
      const lines = base64.match(/.{1,64}/g) || [];
      return `-----BEGIN PUBLIC KEY-----\n${lines.join("\n")}\n-----END PUBLIC KEY-----`;
    }

    return null;
  } catch {
    return null;
  }
}

// 辅助函数：写入 SSH 字符串格式 (uint32 length + data)
function writeSSHString(data: Buffer | string): Buffer {
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(buf.length, 0);
  return Buffer.concat([lenBuf, buf]);
}

// 将 SSH 公钥 blob 转换为 base64 字符串用于比较
function publicKeyBlobToBase64(blob: Buffer): string {
  return blob.toString('base64');
}

// 从 SSH 公钥字符串提取 base64 部分
function extractKeyBase64(sshKey: string): string | null {
  const parts = sshKey.trim().split(" ");
  if (parts.length < 2) return null;
  return parts[1];
}

// 验证 SSH 签名
function verifySSHSignature(message: string, signature: string, sshPublicKey: string): boolean {
  try {
    console.log("[v0] verifySSHSignature - message:", JSON.stringify(message));
    console.log("[v0] verifySSHSignature - message length:", message.length);
    console.log("[v0] verifySSHSignature - message bytes:", Buffer.from(message).toString('hex'));
    
    const parsed = parseSSHSignature(signature);
    if (!parsed) {
      console.log("[v0] Failed to parse signature");
      return false;
    }
    
    console.log("[v0] Parsed namespace:", parsed.namespace);
    console.log("[v0] Parsed hashAlgo:", parsed.hashAlgo);

    // 首先检查签名中的公钥是否与提供的公钥匹配
    const sigPubKeyBase64 = publicKeyBlobToBase64(parsed.publicKeyBlob);
    const providedKeyBase64 = extractKeyBase64(sshPublicKey);
    
    console.log("[v0] Signature pubkey base64 (first 60):", sigPubKeyBase64.substring(0, 60));
    console.log("[v0] Provided key base64 (first 60):", providedKeyBase64?.substring(0, 60));
    
    if (!providedKeyBase64) {
      console.log("[v0] No provided key base64 - skipping");
      return false;
    }
    
    console.log("[v0] Keys match?", sigPubKeyBase64 === providedKeyBase64);
    
    if (sigPubKeyBase64 !== providedKeyBase64) {
      console.log("[v0] Public key mismatch - skipping this key");
      return false;
    }
    
    console.log("[v0] Public key matched! Proceeding with verification");

    const pem = sshKeyToPEM(sshPublicKey);
    if (!pem) {
      console.log("[v0] Failed to convert SSH key to PEM");
      return false;
    }

    // 计算消息哈希
    const hashAlgo = parsed.hashAlgo.toLowerCase();
    console.log("[v0] Using hash algo:", hashAlgo);
    const messageHash = crypto.createHash(hashAlgo).update(message).digest();
    console.log("[v0] Message hash:", messageHash.toString('hex').substring(0, 32) + "...");

    // 构建要验证的数据结构 (SSHSIG protocol section 3)
    // byte[6]   MAGIC_PREAMBLE ("SSHSIG")
    // string    namespace
    // string    reserved
    // string    hash_algorithm
    // string    H(message)
    const toSign = Buffer.concat([
      Buffer.from("SSHSIG"),
      writeSSHString(NAMESPACE),
      writeSSHString(""),  // reserved - empty string
      writeSSHString(parsed.hashAlgo),
      writeSSHString(messageHash),
    ]);

    const sigBlob = parsed.blob;
    let offset = 6 + 4;

    const pubkeyLen = sigBlob.readUInt32BE(offset);
    offset += 4 + pubkeyLen;

    const nsLen = sigBlob.readUInt32BE(offset);
    offset += 4 + nsLen;

    const resLen = sigBlob.readUInt32BE(offset);
    offset += 4 + resLen;

    const hashLen = sigBlob.readUInt32BE(offset);
    offset += 4 + hashLen;

    const sigLen = sigBlob.readUInt32BE(offset);
    offset += 4;
    const sigData = sigBlob.subarray(offset, offset + sigLen);

    let sigOffset = 0;
    const sigTypeLen = sigData.readUInt32BE(sigOffset);
    sigOffset += 4;
    const sigType = sigData.toString("utf8", sigOffset, sigOffset + sigTypeLen);
    sigOffset += sigTypeLen;
    
    console.log("[v0] Signature type from blob:", sigType);

    const actualSigLen = sigData.readUInt32BE(sigOffset);
    sigOffset += 4;
    const actualSig = sigData.subarray(sigOffset, sigOffset + actualSigLen);

    const keyObj = crypto.createPublicKey(pem);

    if (sigType === "ssh-rsa" || sigType === "rsa-sha2-256" || sigType === "rsa-sha2-512") {
      const algo = sigType === "rsa-sha2-512" ? "sha512" : sigType === "rsa-sha2-256" ? "sha256" : "sha1";
      const verifier = crypto.createVerify(algo);
      verifier.update(toSign);
      return verifier.verify(keyObj, actualSig);
    } else if (sigType === "ssh-ed25519") {
      return crypto.verify(null, toSign, keyObj, actualSig);
    } else if (sigType.startsWith("ecdsa-sha2-")) {
      let ecOffset = 0;
      const rLen = actualSig.readUInt32BE(ecOffset);
      ecOffset += 4;
      const r = actualSig.subarray(ecOffset, ecOffset + rLen);
      ecOffset += rLen;
      const sLen = actualSig.readUInt32BE(ecOffset);
      ecOffset += 4;
      const s = actualSig.subarray(ecOffset, ecOffset + sLen);

      const buildInt = (data: Buffer) => {
        const needsPad = data[0] & 0x80;
        const len = data.length + (needsPad ? 1 : 0);
        const buf = Buffer.alloc(2 + len);
        buf[0] = 0x02;
        buf[1] = len;
        if (needsPad) {
          buf[2] = 0x00;
          data.copy(buf, 3);
        } else {
          data.copy(buf, 2);
        }
        return buf;
      };

      const rDer = buildInt(r);
      const sDer = buildInt(s);
      const derSig = Buffer.concat([Buffer.from([0x30, rDer.length + sDer.length]), rDer, sDer]);

      const algo = sigType.includes("256") ? "sha256" : sigType.includes("384") ? "sha384" : "sha512";
      const verifier = crypto.createVerify(algo);
      verifier.update(toSign);
      return verifier.verify(keyObj, derSig);
    }

    return false;
  } catch {
    return false;
  }
}

export async function POST(request: NextRequest): Promise<NextResponse<VerifyResult>> {
  try {
    const body: VerifyRequestBody = await request.json();
    const {
      username,
      signature,
      challenge,
      externalChallengeCode,
      callbackUrl,
      redirectUrl,
    } = body;

    if (!username || !signature || !challenge) {
      return NextResponse.json({
        success: false,
        error: "缺少必要参数",
        errorType: "unknown",
        details: "请提供 GitHub 用户名、签名和验证码",
      });
    }

    const callbackEndpoint = parseHttpUrl(callbackUrl);
    const redirectEndpoint = parseHttpUrl(redirectUrl);

    if (externalChallengeCode) {
      if (!callbackEndpoint || !redirectEndpoint) {
        return NextResponse.json({
          success: false,
          error: "外部回调参数不完整",
          errorType: "unknown",
          details: "外部模式下必须提供合法的 callbackUrl 与 redirectUrl（http/https）",
        });
      }

      const skipCallbackValidation = shouldSkipExternalCallbackValidation(request);
      if (!skipCallbackValidation) {
        const safeCallback = await isSafeExternalCallbackUrl(callbackEndpoint);
        if (!safeCallback) {
          return NextResponse.json({
            success: false,
            error: "回调地址不安全",
            errorType: "unknown",
            details: "callbackUrl 不在允许范围内，或解析到了本地/内网地址",
          });
        }
      }
    }

    if (!signature.includes("-----BEGIN SSH SIGNATURE-----") || !signature.includes("-----END SSH SIGNATURE-----")) {
      return NextResponse.json({
        success: false,
        error: "签名格式错误",
        errorType: "signature_invalid",
        details: "签名必须包含完整的 SSH 签名格式（包括 BEGIN 和 END 标记）",
        suggestion: "请确保复制了完整的签名内容，包括 -----BEGIN SSH SIGNATURE----- 和 -----END SSH SIGNATURE----- 行",
      });
    }

    const parsed = parseSSHSignature(signature);
    if (!parsed) {
      return NextResponse.json({
        success: false,
        error: "签名解析失败",
        errorType: "signature_invalid",
        details: "无法解析签名内容，签名格式可能已损坏",
        suggestion: "请重新���成签名并确保完整复制",
      });
    }

    if (parsed.namespace !== NAMESPACE) {
      return NextResponse.json({
        success: false,
        error: "签名 namespace 不匹配",
        errorType: "signature_content_mismatch",
        details: `签名的 namespace 为 "${parsed.namespace}"，但预期为 "${NAMESPACE}"`,
        suggestion: `请使用正确的命令生成签名，确保 -n 参数为 ${NAMESPACE}`,
      });
    }

    // 获取用户的 GitHub 公钥
    const keysResponse = await fetch(`https://api.github.com/users/${encodeURIComponent(username)}/keys`, {
      headers: {
        Accept: "application/vnd.github.v3+json",
        "User-Agent": "SSH-Signature-Verifier",
      },
    });

    if (keysResponse.status === 404) {
      return NextResponse.json({
        success: false,
        error: "用户不存在",
        errorType: "user_not_found",
        details: `GitHub 用户 "${username}" 不存在`,
        suggestion: "请检查用户名是否正确。注意：需要输入 GitHub 用户名（username），而不是昵称（display name）。用户名可以在个人主页 URL 中找到：github.com/你的用户名",
      });
    }

    if (!keysResponse.ok) {
      return NextResponse.json({
        success: false,
        error: "获取公钥失败",
        errorType: "unknown",
        details: `GitHub API 返回错误：${keysResponse.status}`,
      });
    }

    const keys: GitHubKey[] = await keysResponse.json();

    if (keys.length === 0) {
      return NextResponse.json({
        success: false,
        error: "用户未添加 SSH 公钥",
        errorType: "no_keys",
        details: `GitHub 用户 "${username}" 没有添加任何 Authentication SSH 公钥`,
        suggestion:
          "请在 GitHub 设置中添加 SSH 公钥：\n1. 打开 https://github.com/settings/keys\n2. 点击 'New SSH key'\n3. 选择 'Authentication Key' 类型（不是 Signing Key）\n4. 粘贴你的公钥内容\n\n注意：Signing Key 和 Authentication Key 是分开管理的，验证需要使用 Authentication Key",
      });
    }

    // ���试用每个公钥验证签名
    console.log("[v0] Starting verification with challenge:", challenge);
    console.log("[v0] Total keys to try:", keys.length);
    
    for (const key of keys) {
      console.log("[v0] Trying key:", key.id, "type:", getKeyType(key.key));
      const isValid = verifySSHSignature(challenge, signature, key.key);
      console.log("[v0] Key", key.id, "verification result:", isValid);
      if (isValid) {
        if (externalChallengeCode && callbackEndpoint && redirectEndpoint) {
          const signed = await signExternalChallengeCode(externalChallengeCode, username);

          const callbackPayload = {
            challengeCode: externalChallengeCode,
            verified: true,
            verifier: {
              username,
              keyId: key.id,
              keyType: getKeyType(key.key),
              totalKeys: keys.length,
            },
            signed,
          };

          let callbackResponse: Response;
          try {
            callbackResponse = await fetch(callbackEndpoint.toString(), {
              method: "POST",
              headers: {
                "Content-Type": "application/json",
              },
              body: JSON.stringify(callbackPayload),
              signal: AbortSignal.timeout(8000),
            });
          } catch {
            return NextResponse.json({
              success: false,
              error: "回调通知失败",
              errorType: "unknown",
              details: "回调请求超时或网络异常",
            });
          }

          if (!callbackResponse.ok) {
            return NextResponse.json({
              success: false,
              error: "回调通知失败",
              errorType: "unknown",
              details: `回调地址返回非成功状态：${callbackResponse.status}`,
            });
          }

          return NextResponse.json({
            success: true,
            details: "验证成功，已完成外部系统回调",
            keyId: key.id,
            keyType: getKeyType(key.key),
            totalKeys: keys.length,
            callbackDelivered: true,
            redirectUrl: appendChallengeCode(redirectEndpoint.toString(), externalChallengeCode),
          });
        }

        return NextResponse.json({
          success: true,
          details: `验证成功！`,
          keyId: key.id,
          keyType: getKeyType(key.key),
          totalKeys: keys.length,
        });
      }
    }

    // 所有密钥都无法验证
    return NextResponse.json({
      success: false,
      error: "签名验证失败",
      errorType: "signature_content_mismatch",
      details: `已尝试该用户的全部 ${keys.length} 个公钥，均无法验证签名`,
      suggestion: `可能的原因：
1. 签名内容被修改（��见于 Windows 终端管道处理问题）
   - Windows PowerShell 会对特殊字符进行转义处理
   - 建议在 Git Bash、WSL 或 Linux/macOS 终端中执行命令
   
2. 使用的私钥与 GitHub 上的公钥不匹配
   - 确保使用的是已添加到 GitHub 的密钥对应的私钥
   - 检查 ~/.ssh/ 目录下的密钥文件
   
3. 公钥添加为 Signing Key 而非 Authentication Key
   - GitHub 的 Signing Key 和 Authentication Key 是分开的
   - 请确保公钥添加在 Authentication Keys 列表中

4. 验证码已过期或被修改
   - 请刷新页面获取新的验证码后重新签名`,
    });
  } catch (error) {
    console.error("Verification error:", error);
    return NextResponse.json({
      success: false,
      error: "服务器错误",
      errorType: "unknown",
      details: "验证过程中发生错误",
    });
  }
}
