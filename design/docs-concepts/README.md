# Two ways into the Microsandbox docs

Open [the prototype](index.html) in a browser. It runs locally. The code samples show expected output and never start a sandbox. Reference links open the current docs.

## A. Start with where the code runs

[Get started](index.html#start) asks one question. A Cloud customer can go straight to an API key and a command. A web developer can go straight to a browser example. A reader on a Linux host without KVM can choose local WebAssembly before spending time on hardware setup.

I’d use this as the front page. It gives three familiar places equal weight and offers a second local option where the hardware requirement matters. Test whether people looking specifically for Unkernel spot both links.

## B. Start with one command

[Walkthrough](index.html#tour/cloud) follows one command from the caller into Linux and back. Choose a different environment and the illustration, prerequisites and code change together. The last step explains which state survives.

This works best for readers evaluating how Microsandbox fits into an application. Someone who already has a Cloud API key would have to read past an extra step. I’d put the walkthrough next to the quickstarts and link to it from the product overview.

## The other entrance is search

[Save a cloud snapshot](index.html#save/cloud) should make sense to someone who never saw the home page. The title names the environment. The first paragraph gives the condition that could stop the reader. The next paragraph explains why the sandbox from the quickstart disappeared.

Try the same task in [a local VM](index.html#save/vm), [local Wasm](index.html#save/wasm) and [a browser](index.html#save/web). The browser guide changes the verb to “suspend” because it saves VM memory through a different API. The [comparison](index.html#compare) links to the appropriate procedure for each case.

## How the rest of the site would fit

| Section | What readers should find |
| --- | --- |
| Get started | The three destinations, the local Wasm option, a first command, and an explanation of where it ran. |
| Guides | Tasks grouped by commands, files, networking, persistence, and operations. Keep the current environment when following links. Give agent, CI, and integration recipes a stated starting environment. |
| Compare features | Requirements and limits by operation. Split features when the answer changes, such as saving a disk and preserving a running process. |
| Reference | CLI, the language SDKs, the Unkernel web SDK, configuration, and Cloud REST endpoints. Keep signatures easy to scan. Link back to the relevant task. |
| Cloud | API keys, teams, services, pricing, quotas, monitoring, and audit logs. Link here directly from the dashboard and the Cloud quickstart. |
| Security and operations | Separate the hardware VM boundary from Unkernel and browser execution. Label diagrams by runtime. Include deployment, enterprise controls, troubleshooting, migration guides, and release history. |

Use “Cloud” for the managed service. Explain “remote” where a reader encounters `--remote`, an SDK selector, or a custom endpoint. Local describes where the VM runs. Both libkrun and Unkernel can run locally. The web SDK has its own setup and lifecycle.

## Writing and illustration

- Lead with the action, the requirement that could block it, and the smallest working example. Show the result and say what remains afterward. Link to one likely next task.
- Prefer “Stop a persistent sandbox before taking a cloud snapshot” to “Limited on cloud.” The reader needs to know what to change.
- Give each illustration a job. The pixel computer, server, chip, and tab identify the environment. Keep the same captions, icons and colors in both themes. Give every diagram a text explanation. Draw the path a command or file takes and name who holds it at the end.
- Review existing pictures against the implementation. For example, the [current trust diagram](../../docs/images/security/trust-boundary-light.svg) names KVM and HVF. Scope it to the hosts it depicts. Give the browser worker and local Wasm worker their own diagrams after the runtime owners verify them.

## Mintlify implementation

Keep [Mintlify navigation](https://www.mintlify.com/docs/organize/navigation), search, code groups, and OpenAPI generation. Use [MDX components](https://www.mintlify.com/docs/customize/react-components) for the illustrated chooser, walkthrough, and comparison. The prototype’s header, search logic, theme switcher and hash routes stand in for the docs shell.

Give each distinct procedure an indexable page with a stable URL. Link between variants with ordinary links. Use shared snippets when only a command changes. Keep environment selection separate from language selection. Readers should still see requirements and examples if interaction is unavailable.

Generate the comparison and short eligibility notes from the same reviewed list of operations. Record the implementation or test, scope, and first verified release for each entry. Put the condition in the cell. If support is unknown, say so. Ask the feature owner to review changed examples and graphics with the code that changes their behavior.

Start with the home page, one quickstart per environment, and snapshots. Before moving anything, inventory public URLs and anchors against the deployed docs and the intended release branch. The [live Cloud overview](https://docs.microsandbox.dev/cloud/overview) already differs from [this branch](../../docs/cloud/overview.mdx). Preserve current links, redirect moves, and verify search results, examples, and both themes in Mintlify.

## Review checks

- Can a Cloud user run the first command without reading about local hypervisors or changing their default connection?
- Can someone without KVM find the local CLI without reading browser setup?
- Can a web developer find the private package requirement and Vite configuration before copying the example?
- Can a reader who came from search tell whether a running process will survive a snapshot?

The examples reflect `feat/unkernel-wasm-agentd` at `cd97e8a72`. Unkernel is labeled Preview for this exercise. The [browser package](../../packages/unkernel-runtime/package.json) is private in this checkout. Recheck release and distribution details before publication. The dot-matrix mark comes from the Microsandbox landing site. The local Geist font files include their [license](assets/OFL.txt).
