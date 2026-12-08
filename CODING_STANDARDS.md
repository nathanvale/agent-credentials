# Coding standards

Write this repository's own rules in this file, above or below the Marked block.
Bootstrap wrote the block, and the Template upgrade rewrites it. Never edit
inside it: a check refuses a hand edit and tells you to restore the block.

<!-- BEGIN:agent-repo-template-coding-standards -->

## Standards sources

A reviewer loads these standards sources, all inside this repository:

- this file;
- [GLOSSARY.md](GLOSSARY.md) and every glossary [GLOSSARY-MAP.md](GLOSSARY-MAP.md)
  links, because names come from the glossary;
- the checks this block lists. Their refusal messages are the standard for
  every mechanical rule.

## Template rules

Cite a rule as "CODING_STANDARDS.md" plus its ID. An ID stays the same across
rewrites, so a citation keeps pointing at its rule. The template's IDs start
with `T`, so they never clash with a repository's own rules.

| ID | Rule                                                                                                                       | Mark      | Witness                                                                                | Gate                                    | Guide     |
| -- | -------------------------------------------------------------------------------------------------------------------------- | --------- | -------------------------------------------------------------------------------------- | --------------------------------------- | --------- |
| T1 | Copy a proven setup from its canonical source before writing your own                                                      | judgement | the repository owner asked for proven setups to be reused, not rewritten               | none                                    | [T1](#t1) |
| T2 | A new gate compares a change with its merge base, never the branch's upstream                                              | hard      | a gate compared with the branch upstream and reported green on a change already pushed | Fallow audit in `bun run check`         | [T2](#t2) |
| T3 | Name with glossary words; a refused word goes into its glossary, and into the plain-word list only when no concept owns it | hard      | a word the glossary lacked was added to the plain-word list to pass the check          | the Names check                         | [T3](#t3) |
| T4 | Every failure names its cause and its Repair                                                                               | hard      | a front-door refusal stated its cause and no Repair                                    | the installed kernel's refusal contract | [T4](#t4) |
| T5 | Prove a change against the real artifact (the real command, the planted fault, a generated repository), never a proxy      | judgement | a change passed against a mock and failed in the real command                          | none                                    | [T5](#t5) |
| T6 | Output written for agents prints failures only, one line per finding, with a docs link                                     | judgement | a success table in agent output buried the one failing line                            | none                                    | [T6](#t6) |
| T7 | Pull requests land by squash merge only; the pull request title is the commit subject and follows the commit rules         | hard      | a pull request landed with a merge commit or a non-conventional title                  | the repository settings and Hosted check | [T7](#t7) |

Mark: **hard** means a gate enforces the mechanical part and a breach blocks
the change; **judgement** means the reviewer weighs the change against the
guide.

Rules a tool enforces are left out, and the reviewer skips them. The checks
that enforce them: the suppression ratchet, the Names check, the glossary
contract, and the File size gate.

### T1

Look for the setup in its canonical source (the skills repository for lint,
test and Fallow settings, the kernel for command-line contracts) and copy it,
adapted to this repository. Write your own only when the source has nothing, and
say so in the pull request. A copy keeps its source's names, so a later move
can diff the two. Example: `tests/support/loopback-connect-probe.ts` is kept as
the source repository wrote it, so generated repositories switch with an import
change only. See [that file](tests/support/loopback-connect-probe.ts).

### T2

A gate that reads "what changed" must compare the working tree or branch with
the merge base against main, not with the branch's upstream. An upstream moves
with each push, so a finding already pushed vanishes from the comparison and the
gate reports green. Example: `mergeBaseOf` finds the common ancestor of a
revision and `HEAD`, and the Names check's `--against` mode judges from it. See
[scripts/glossary.ts](scripts/glossary.ts).

### T3

Every file, folder and public name uses words a glossary holds. When the Names
check refuses a word, first look for the glossary term that already means it.
If none does, add an entry to the glossary that owns the concept, with its
meaning and boundary. Add the word to the plain-word list only when it names no
concept, such as a tool's fixed file name, and record the reason beside it.
Never add a word to pass the check. Example: `turbo` and `rumdl` are plain words
because they are tools' own names. See [names-plain-words.json](names-plain-words.json).

### T4

A refusal says what failed and what to do next, in one message the reader can act
on without opening the source. Name the cause, then the Repair, and where a
check can be run again, the command that proves the repair. A failure with no
Repair line is a defect. Example: every refusal in the Names check ends with
"Repair:". See [scripts/check-names.ts](scripts/check-names.ts).

### T5

Show that a change works by running the real thing: the command a person runs,
the Negative control kept as a Planted fault, a repository Bootstrap generated. A stand-in
that shares only the name, such as a mock of the tool under test or a hand-made
fixture where a real generated repository is cheap, proves the stand-in. If the
real run is impossible, say so as a proof gap. Example: the Bootstrap tests
generate a repository into a temporary folder and run its own commands. See
[tests/template/bootstrap](tests/template/bootstrap).

### T6

Anything an agent reads prints failures only, never a success table, with one
line per finding and a link to the page that explains the rule. Long logs go to
a file the line names. Success is silence and an exit code. Example: the Names
check writes one line per problem to standard error and exits 1. See
[scripts/check-names.ts](scripts/check-names.ts).

### T7

Squash is the only merge method. Merge with
`gh pr merge <n> --squash --match-head-commit <sha>`. GitHub builds the squash
commit from the pull request title and body (`PR_TITLE` and `PR_BODY`), so the
pull request title is the commit subject and follows the commit rules: a
conventional commit type prefix (`feat:`, `fix:`, `chore:`, `docs:`, and so on)
and no em or en dashes outside backticks in the title or body. Merging `main`
into a branch stays allowed; never rebase or force-push.

## Overrides of the smell baseline

The review skill's baseline flags some patterns this template endorses.
Do not report them:

- **Middle Man.** Glue scripts and front-door command modules that only delegate.
- **Duplicated Code.** Setup copied from skills or the kernel under T1, and the
  scripts Bootstrap copies until the Toolkit split.
- **Speculative Generality.** Workspace-ready checks, such as the
  `packages/<name>/src` refusal, that guard a shape no package has yet.
- **Recorded hits.** An entry is a known violation kept on purpose. Remove it
  only by fixing the violation, never as dead data.

<!-- END:agent-repo-template-coding-standards -->
