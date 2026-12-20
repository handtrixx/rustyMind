---
title: rustyMind
nav: start
order: 1
description: rustyMind is a self-hosted service that gives your agents and servers one searchable, audited knowledge base.
---
<!-- html -->
<section class="hero" aria-labelledby="top-h">
<div>
<h1 id="top-h">One knowledge base for everything you run</h1>
<p class="lead">rustyMind serves your git-backed knowledge base to agents by meaning, lets them write through one audited door, and keeps users, scopes and audit history in the same service.</p>
<p class="actions"><a class="primary" href="quickstart.html">Run it in ten minutes</a><a href="concepts.html">How it works</a><a href="security.html">Security model</a></p>
</div>
</section>

<section class="rows" aria-labelledby="why-h">
<h2 id="why-h">Why one service</h2>
<div>
<p>Knowledge and configuration have the same access problem: many machines and agents, each needing a different slice, each needing to be revoked on its own. rustyMind gives every client its own token, its own read scope and its own modules, and records who touched what.</p>
<ul>
<li>One request log with the name of the caller, so you can tell which token is still in use before you retire it.</li>
<li>One audit database for administrative and knowledge-base actions, with client activity and time-boxed elevations.</li>
<li>One token rotation procedure that replaces the registry entry and verifies the old token is rejected.</li>
</ul>
</div>
</section>

<section class="rows" aria-labelledby="ways-h">
<h2 id="ways-h">Four ways in</h2>
<div>
<p>Each consumer uses the door that suits it, and all reach the same code with the same token and the same limits.</p>
<ul>
<li><strong>MCP</strong> for agents: one combined endpoint and one endpoint per module. <a href="clients.html">Connect Claude Code, Zed or any client</a>.</li>
<li><strong>REST and CLI</strong> for pipelines and servers: every tool is a <code>POST</code>, and <code>rmctl</code> runs any tool. <a href="ci.html">Use it from CI</a>.</li>
<li><strong>Web GUI</strong> for people: search, edit, users, audit and a form for every visible tool. <a href="gui.html">Web GUI</a>.</li>
<li><strong>Modules</strong> decide who gets what: switch features off for an instance, an endpoint or a single user. <a href="modules.html">Modules</a>.</li>
</ul>
</div>
</section>

<section class="rows" aria-labelledby="fit-h">
<h2 id="fit-h">What it is and is not</h2>
<div>
<h3 class="yes">A fit</h3>
<ul class="yes">
<li>A scoped, audited knowledge base for agents and pipelines.</li>
<li>Rules, host notes and skills served from one configuration repository.</li>
<li>Small file bundles synced to hosts with hashes and atomic writes.</li>
</ul>
<h3 class="not">Not a fit</h3>
<ul class="not">
<li>A multi-tenant secrets platform. Use your secret manager for credential values.</li>
<li>A high-availability cluster. It is one process with one audit database and one Redis index.</li>
<li>A full-text document store. It indexes Markdown pages from git.</li>
</ul>
</div>
</section>
