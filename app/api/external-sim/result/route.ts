import { NextRequest, NextResponse } from "next/server";
import { getExternalCallback } from "@/lib/external-sim-store";

export async function GET(request: NextRequest) {
  const challengeCode = request.nextUrl.searchParams.get("challengecode")?.trim();

  if (!challengeCode) {
    return NextResponse.json(
      {
        success: false,
        error: "缺少 challengecode",
      },
      { status: 400 },
    );
  }

  const record = getExternalCallback(challengeCode);
  return NextResponse.json({
    success: true,
    challengeCode,
    found: Boolean(record),
    record,
  });
}

