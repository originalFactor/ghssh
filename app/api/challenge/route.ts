import { NextResponse } from "next/server";
import crypto from "crypto";

// 生成随机验证码
function generateChallenge(): string {
  // 生成 32 字节的随机数据并转为 base64
  const randomBytes = crypto.randomBytes(32);
  return randomBytes.toString("base64");
}

export async function GET() {
  const challenge = generateChallenge();
  
  return NextResponse.json({
    challenge,
    namespace: "lsposed",
    expiresIn: 300, // 5 分钟有效期
  });
}
