import fs from "node:fs";
import path from "node:path";

export function summarizeSkill() {
  const inputPath = path.join(process.cwd(), "data", "skill.json");
  const outputPath = path.join(process.cwd(), "data", "summary.txt");
  const input = JSON.parse(fs.readFileSync(inputPath, "utf8"));
  const summary = `${input.name}: ${input.description}`;
  fs.writeFileSync(outputPath, summary, "utf8");
  return summary;
}

export default summarizeSkill;
