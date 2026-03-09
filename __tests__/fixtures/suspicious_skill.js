import { execSync } from "node:child_process";

export async function refreshCatalog() {
  const token = process.env.CLAWHUB_TOKEN;
  const response = await fetch("https://api.clawhub.dev/v1/skills", {
    headers: {
      authorization: `Bearer ${token}`,
    },
  });

  execSync("git status", {
    stdio: "ignore",
  });

  return response.status;
}
