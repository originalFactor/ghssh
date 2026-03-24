"use client";

import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Field, FieldLabel, FieldDescription, FieldGroup } from "@/components/ui/field";
import { Spinner } from "@/components/ui/spinner";
import {
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Copy,
  Github,
  Terminal,
  Key,
} from "lucide-react";

interface VerifyResult {
  success: boolean;
  error?: string;
  errorType?:
    | "signature_invalid"
    | "user_not_found"
    | "no_keys"
    | "signature_content_mismatch"
    | "unknown";
  details?: string;
  suggestion?: string;
}

const SIGN_COMMAND = `echo -En "g2Re8dRHLCIgEqE8h5LLOZnHR3mK7g/Z/S/e/LNb457bHXd3\\ZGg 8CDIc01EifuU" | ssh-keygen -Y sign -n lsposed -f ~/.ssh/id_rsa`;

export function VerificationForm() {
  const [username, setUsername] = useState("");
  const [signature, setSignature] = useState("");
  const [isLoading, setIsLoading] = useState(false);
  const [result, setResult] = useState<VerifyResult | null>(null);
  const [copied, setCopied] = useState(false);

  const handleCopyCommand = async () => {
    await navigator.clipboard.writeText(SIGN_COMMAND);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setIsLoading(true);
    setResult(null);

    try {
      const response = await fetch("/api/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: username.trim(), signature: signature.trim() }),
      });

      const data: VerifyResult = await response.json();
      setResult(data);
    } catch {
      setResult({
        success: false,
        error: "网络错误",
        errorType: "unknown",
        details: "无法连接到服务器，请检查网络连接",
      });
    } finally {
      setIsLoading(false);
    }
  };

  const getErrorIcon = (errorType?: string) => {
    switch (errorType) {
      case "user_not_found":
      case "no_keys":
        return <Github className="h-5 w-5" />;
      case "signature_invalid":
      case "signature_content_mismatch":
        return <AlertTriangle className="h-5 w-5" />;
      default:
        return <XCircle className="h-5 w-5" />;
    }
  };

  return (
    <div className="w-full max-w-2xl mx-auto space-y-6">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Key className="h-5 w-5" />
            GitHub SSH 签名验证
          </CardTitle>
          <CardDescription>
            通过 SSH 签名验证您的 GitHub 身份
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div className="mb-6 p-4 bg-muted rounded-lg">
            <div className="flex items-start gap-3">
              <Terminal className="h-5 w-5 mt-0.5 flex-shrink-0" />
              <div className="flex-1 min-w-0">
                <p className="text-sm font-medium mb-2">
                  1. 在终端中执行以下命令生成签名：
                </p>
                <div className="relative">
                  <pre className="text-xs bg-background p-3 rounded border overflow-x-auto">
                    <code className="break-all whitespace-pre-wrap">{SIGN_COMMAND}</code>
                  </pre>
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    className="absolute top-1 right-1"
                    onClick={handleCopyCommand}
                  >
                    {copied ? (
                      <CheckCircle2 className="h-4 w-4 text-green-500" />
                    ) : (
                      <Copy className="h-4 w-4" />
                    )}
                  </Button>
                </div>
                <p className="text-xs text-muted-foreground mt-2">
                  提示：如果你使用的不是 RSA 密钥，请将{" "}
                  <code className="bg-background px-1 rounded">~/.ssh/id_rsa</code>{" "}
                  替换为你的私钥路径（如{" "}
                  <code className="bg-background px-1 rounded">~/.ssh/id_ed25519</code>
                  ）
                </p>
              </div>
            </div>
          </div>

          <form onSubmit={handleSubmit}>
            <FieldGroup>
              <Field>
                <FieldLabel>GitHub 用户名</FieldLabel>
                <Input
                  placeholder="例如：octocat"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  required
                />
                <FieldDescription>
                  输入你的 GitHub 用户名（不是昵称），可在个人主页 URL 中找到
                </FieldDescription>
              </Field>

              <Field>
                <FieldLabel>SSH 签名</FieldLabel>
                <Textarea
                  placeholder={`-----BEGIN SSH SIGNATURE-----
...
-----END SSH SIGNATURE-----`}
                  value={signature}
                  onChange={(e) => setSignature(e.target.value)}
                  required
                  rows={8}
                  className="font-mono text-sm"
                />
                <FieldDescription>
                  粘贴完整的 SSH 签名内容，包括 BEGIN 和 END 行
                </FieldDescription>
              </Field>

              <Button type="submit" disabled={isLoading} className="w-full">
                {isLoading ? (
                  <>
                    <Spinner className="mr-2" />
                    验证中...
                  </>
                ) : (
                  "验证签名"
                )}
              </Button>
            </FieldGroup>
          </form>
        </CardContent>
      </Card>

      {result && (
        <Alert variant={result.success ? "default" : "destructive"}>
          {result.success ? (
            <CheckCircle2 className="h-5 w-5 text-green-500" />
          ) : (
            getErrorIcon(result.errorType)
          )}
          <AlertTitle>
            {result.success ? "验证成功" : result.error}
          </AlertTitle>
          <AlertDescription>
            <div className="space-y-3">
              {result.details && (
                <p className="whitespace-pre-wrap">{result.details}</p>
              )}
              {result.suggestion && (
                <div className="mt-3 p-3 bg-background rounded-lg border">
                  <p className="font-medium text-sm mb-1">解决方法：</p>
                  <p className="text-sm whitespace-pre-wrap">{result.suggestion}</p>
                </div>
              )}
            </div>
          </AlertDescription>
        </Alert>
      )}

      <Card>
        <CardHeader>
          <CardTitle className="text-base">常见问题</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4 text-sm">
          <div>
            <p className="font-medium">Q: 为什么提示用户不存在或未添加公钥？</p>
            <p className="text-muted-foreground mt-1">
              A: 请确保：
              <br />
              1. 输入的是 GitHub 用户名（username），而非显示名称（nickname）
              <br />
              2. 已在 GitHub 设置中添加 SSH Authentication Key（非 Signing Key）
            </p>
          </div>
          <div>
            <p className="font-medium">Q: 为什么签名验证失败？</p>
            <p className="text-muted-foreground mt-1">
              A: Windows 终端（如 PowerShell）可能会修改管道中的特殊字符。建议在
              Git Bash、WSL 或 Linux/macOS 终端中执行签名命令。
            </p>
          </div>
          <div>
            <p className="font-medium">Q: Authentication Key 和 Signing Key 有什么区别？</p>
            <p className="text-muted-foreground mt-1">
              A: GitHub 将 SSH 密钥分为两类：Authentication Key 用于 Git
              操作认证，Signing Key 用于提交签名。此验证工具使用的是
              Authentication Key API，请确保你的公钥添加在正确的位置。
            </p>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
