---
title: rustyMind
nav: start
order: 1
description: rustyMind is a self-hosted service that gives your agents and servers one searchable knowledge base and one encrypted secret vault.
---
<!-- html -->
<section class="hero" aria-labelledby="top-h">
<div>
<h1 id="top-h">One memory and one vault for everything you run</h1>
<p class="lead">rustyMind serves your git-backed knowledge base to agents by meaning, lets them write to it through one audited door, and keeps your secrets encrypted and versioned in the same service.</p>
<p class="actions"><a class="primary" href="quickstart.html">Run it in ten minutes</a><a href="concepts.html">How it works</a><a href="security.html">Security model</a></p>
</div>
<figure class="figure">
<svg class="strata" viewBox="0 0 480 340" role="img" aria-labelledby="strata-t strata-d">
<title id="strata-t">Version history of one vault entry</title>
<desc id="strata-d">A stack of four layers for the entry app/DB_PASSWORD, newest on top: version 4 is a restore of version 1, below it versions 3, 2 and 1. Nothing is overwritten.</desc>
<rect class="s-bg" x="0" y="0" width="480" height="340" rx="4"/>
<rect class="layer now" x="24" y="24" width="432" height="54" rx="2"/>
<text class="on-layer" x="42" y="56">v4  restored from v1</text><text class="on-layer num" x="438" y="56" text-anchor="end">3f9a1c70b2e4</text>
<rect class="layer" x="44" y="90" width="392" height="54" rx="2"/>
<text x="62" y="122">v3  changed</text><text class="dim num" x="418" y="122" text-anchor="end">8d02e5a6c1f7</text>
<rect class="layer" x="64" y="156" width="352" height="54" rx="2"/>
<text x="82" y="188">v2  changed</text><text class="dim num" x="398" y="188" text-anchor="end">b71c04d9ee32</text>
<rect class="layer old" x="84" y="222" width="312" height="54" rx="2"/>
<text x="102" y="254">v1  created</text><text class="dim num" x="378" y="254" text-anchor="end">3f9a1c70b2e4</text>
<path class="rule" d="M24 296 H456"/>
<text class="dim cap" x="24" y="319">app / DB_PASSWORD, as vault_history shows it</text>
</svg>
<figcaption>Each line is one version of one entry. The number is a fingerprint of the value, never the value. Version 4 equals version 1 because it was restored from it.</figcaption>
</figure>
</section>

<section class="rows" aria-labelledby="what-h">
<h2 id="what-h">What it is</h2>
<div>
<p>A single Rust service with two jobs that agents and servers otherwise solve badly, in several places at once.</p>
<p><strong>A knowledge base.</strong> Markdown pages in a git repository are indexed into Redis and searched by meaning and by keyword together. Agents read through MCP, a scoped user sees only the repositories they were granted, and writes go through one audited endpoint that refuses secret-shaped content.</p>
<p><strong>A vault.</strong> Secrets are stored per namespace, encrypted with ChaCha20-Poly1305, versioned, and handed to deployments as an environment file, a set of files, or a process environment. Every change keeps the previous version, and nothing is overwritten in place.</p>
</div>
</section>

<section class="rows" aria-labelledby="why-h">
<h2 id="why-h">Why one service</h2>
<div>
<p>Knowledge and credentials have the same access problem: many machines and agents, each needing a different slice, each needing to be revoked on its own. rustyMind gives every client its own token, its own read scope and its own vault namespaces, and records who touched what.</p>
<ul>
<li>One request log with the name of the caller, so you can tell which token is still in use before you retire it.</li>
<li>One backup story: a consistent snapshot of the vault plus a restore drill that proves the snapshot decrypts.</li>
<li>One rotation procedure for a client token that does not orphan the secrets that client holds.</li>
</ul>
</div>
</section>

<section class="rows" aria-labelledby="doors-h">
<h2 id="doors-h">Every feature, four doors</h2>
<div>
<p>Each consumer uses the door that suits it, and all four reach the same code with the same token and the same limits. Nothing exists only in one of them.</p>
<ul>
<li><strong>MCP</strong> for agents: one combined endpoint and one endpoint per module. <a href="clients.html">Connect Claude Code, Zed or any client</a>.</li>
<li><strong>REST and CLI</strong> for pipelines and servers: every tool is a <code>POST</code>, <code>rmctl</code> runs any tool, <code>rmvault</code> delivers secrets. <a href="ci.html">Use it from CI</a>.</li>
<li><strong>Web GUI</strong> for people: search, edit, secrets, users, audit and a form for every tool. <a href="gui.html">Web GUI</a>.</li>
<li><strong>Modules</strong> decide who gets what: switch features off for an instance, an endpoint or a single user. <a href="modules.html">Modules</a>.</li>
</ul>
</div>
</section>

<section class="rows" aria-labelledby="try-h">
<h2 id="try-h">Try it</h2>
<div>
<p>You need Docker, a Gitea instance with a repository of Markdown pages, and an embeddings endpoint (any OpenAI-compatible server).</p>
</div>
</section>
<!-- /html -->

```bash
git clone https://github.com/handtrixx/rustyMind.git && cd rustyMind
cp .env.example .env && chmod 600 .env     # set GITEA_URL, GITEA_TOKEN, GIT_REPOS, EMBED_URL
docker compose up -d --build
curl -s http://127.0.0.1:8000/healthz        # ok
```

<!-- html -->
<section class="rows" aria-labelledby="fit-h">
<h2 id="fit-h">Fit and limits</h2>
<div class="two">
<div>
<h3>Good fit</h3>
<ul>
<li>You run several agents or servers and want one shared memory for them.</li>
<li>Your knowledge already lives in git as Markdown.</li>
<li>You want secrets out of scattered <code>.env</code> files, with history and rotation, and can run one more service.</li>
</ul>
</div>
<div>
<h3 class="not">Not a fit</h3>
<ul class="not">
<li>A multi-tenant secrets platform. The vault is derived from tokens held in one registry file; read the <a href="security.html">security model</a> before you rely on it.</li>
<li>A high-availability cluster. It is one process with one SQLite file.</li>
<li>A full-text document store. It indexes Markdown pages from git.</li>
</ul>
</div>
</div>
</section>
<!-- /html -->
