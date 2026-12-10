# Contributing

Report outdated commands, broken links, or unclear explanations through the repository's issue tracker. Include the page or command, the expected result, and the operating system and tool version you used. Follow the [code of conduct](CODE_OF_CONDUCT.md).

## Submit a guide or exercise

- Start with a specific reader problem and state the required tools.
- Use small synthetic inputs and give the expected result. Describe platform differences next to the affected command.
- Put guide pages in `guides/` and reference any relevant exercise from the README. The offline search indexes the guide and practice pages automatically.
- Add practice files under `practice/fixtures/`. Update the verification script and expected results when changing a fixture.
- Link to primary documentation for commands and fields that vary across releases.

## Run checks locally

Use the Node.js version in [`.nvmrc`](.nvmrc), then run:

```sh
npm ci --ignore-scripts
npm test
```

For full practice verification, install Python 3, jq, and Wireshark's command-line tools. Run the following from the repository root using Bash:

```sh
npm run verify:practice
```

Include the commands you ran and any platform-specific results in your pull request.
