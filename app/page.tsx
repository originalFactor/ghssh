import { VerificationForm } from "@/components/verification-form";

export default function Home() {
  return (
    <main className="min-h-screen py-12 px-4">
      <div className="max-w-4xl mx-auto">
        <header className="text-center mb-10">
          <h1 className="text-3xl font-bold mb-3">SSH 签名身份验证</h1>
          <p className="text-muted-foreground max-w-xl mx-auto">
            使用您的 SSH 私钥签名特定内容，并通过 GitHub 公钥验证您的身份。
            这是一种安全的身份验证方式，无需暴露您的私钥。
          </p>
        </header>
        <VerificationForm />
      </div>
    </main>
  );
}
