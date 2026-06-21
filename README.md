# Skill Safety Scanner

A deterministic Jae Hugh AI Lab review tool for agent skills, prompts, scripts, and manifests. It identifies risky capabilities and patterns without executing submitted code.

- Production: https://skills.johnhughesai.com
- Health: https://skills.johnhughesai.com/health
- Capabilities: https://skills.johnhughesai.com/api/capabilities
- API: `POST /api/scan` with `{ "content": "...", "filename": "SKILL.md" }`

## Local verification

```powershell
npm install
npm test
npm run check
npx wrangler deploy --dry-run
```

## Safety boundary

Inputs are capped at 200 KB. The Worker never executes code, follows submitted links, clones repositories, resolves packages, or stores scans. Findings are heuristics and require human review.

## Attribution

Risk categories and the defensive purpose are informed by [NVIDIA/SkillSpector](https://github.com/NVIDIA/SkillSpector), Apache-2.0. This is an independent, constrained edge adaptation and not an NVIDIA product.
