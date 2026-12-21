# Your own rules

qshift knows the common crypto libraries of each language. If your code goes through a library of your own, such as a company wrapper around RSA or ECDSA, qshift cannot know that `acme_seal.keys.new_rsa` makes an RSA key. A small rule file tells it.

```sh
qshift rules test --rules .qshift/rules      # run the examples in your rule files
qshift scan --rules .qshift/rules .          # scan with them
```

`--rules` takes a folder: every `.yaml` or `.yml` file in it is read, and a file may hold several rules separated by `---`. You can also name the folder once in `.qshift.yml` (`rules: .qshift/rules`, relative to that file), and the GitHub Action takes it with `args: --rules .qshift/rules`.

Your rules only add findings. A rule with the id of a built-in rule stops the scan with an error, so a rule file cannot switch a built-in check off.

## A complete file

[`docs/examples/rules/acme-seal.yaml`](examples/rules/acme-seal.yaml) is a working file for an invented library. One rule of it:

```yaml
id: acme-seal-rsa-key
language: python
description: RSA key made with acme_seal, the company's own crypto wrapper
match:
  library: acme_seal
  calls:
    - acme_seal.keys.new_rsa
finding:
  algorithm: RSA
  primitive: signature
  level: critical
  confidence: high
  fix: "Use acme_seal.keys.new_mldsa (ML-DSA-87) once the wrapper offers it; ask the platform team."
examples:
  finds:
    - |
      from acme_seal import keys
      key = keys.new_rsa(3072)
  skips:
    - |
      from other_seal import keys
      key = keys.new_rsa(3072)
```

## The fields

| Field | What to write |
| --- | --- |
| `id` | A name of your own, unique among your rules and different from every built-in id (`qshift rules list` shows those). Findings and `qshift:ignore` lines use it. |
| `language` | `python`, `java` (also Kotlin, Scala, Groovy), `javascript` (also TypeScript), `csharp`, `go`, `c` (also C++), `rust`, `php`, `ruby`, `swift`, `dart`, `lua`, `erlang` (also Elixir), `solidity`, `shell`, `terraform`, `k8s` (Kubernetes manifests) or `conf` (server and library config files). |
| `description` | One line for people reading the rule. |
| `match.library` | A text the file must contain for the rule to run, usually the import name: `acme_seal`, `com.acme.seal`, `Acme.Seal`, `example.com/seal`, `@acme/seal`. |
| `match.calls` | The full name of each call, starting with the library: `acme_seal.keys.new_rsa`, `com.acme.seal.RsaSigner` (for `new RsaSigner(...)`), `acme::Signer::new`. Parts are joined by `.` or `::`. |
| `match.patterns` | Instead of or next to `calls`: regular expressions (Go RE2 syntax), for anything `calls` cannot say. |
| `match.not_patterns` | Regular expressions that cancel a match on the same line. |
| `match.requires_import` | More texts of which the file must hold at least one (`library` is added to them). |
| `finding.algorithm` | What the code uses: `RSA`, `ECDSA`, `ECDH`, `DH`, `DSA`, `Ed25519`, `X25519`, `secp256k1`, `MD5`, `SHA-1`, `DES`, `3DES`, `RC4`, and so on. |
| `finding.primitive` | `signature`, `kem` (key transport), `key-agreement`, `signature-or-kem` (when the call can do either), `cipher`, `ae` (authenticated encryption), `hash`, `mac`, `kdf`, `drbg` (random numbers) or `protocol`. |
| `finding.level` | `critical` (quantum-vulnerable), `high` (weak today), `medium` (below the profile, such as ML-KEM-768 under CNSA 2.0) or `info` (a note, not graded). |
| `finding.confidence` | `high`, `medium` or `low`. |
| `finding.fix` | What to do instead, shown with every finding. |
| `finding.key_size_capture` | Optional: a regular expression with one group that reads the key size from the line, such as `new_rsa\((\d+)`. |
| `examples.finds` | Code the rule must find. At least one when `examples` is there. |
| `examples.skips` | Code that looks alike and must not be found. |
| `examples.file` | Optional: the file name the examples are scanned as. The default comes from the language (`app.py`, `App.java`, `app.conf` ...). |

## How `calls` matches

A call counts when the file contains `library` and a line calls the last part of the name, written alone or after any of the parts before it. For `acme_seal.keys.new_rsa` these lines match:

```python
key = new_rsa(2048)
key = keys.new_rsa(2048)
key = acme_seal.keys.new_rsa(2048)
```

These do not: `other.new_rsa(2048)` (a method of another name), `my_new_rsa(2048)`, `keys.new_rsa_pss(2048)` and `keys.new_rsa` without a call.

A method called on an object (`signer.sign()`) is not followed back to its class: name the constructor or factory that picks the algorithm instead (`com.acme.seal.RsaSigner`).

## Testing a rule

`qshift rules test --rules DIR` scans each example as a file of its own with only that rule active, and prints one line per rule:

```text
ok    acme-seal-rsa-key (2 finds, 2 skips)
ok    acme-seal-java-rsa-signer (2 finds, 1 skips)
2 rules tested, 0 failed, 0 without examples
```

A `finds` example that gives no finding, or a `skips` example that gives one, prints `FAIL` with the example and makes the command exit with 1, so it can run in CI next to the scan. Rules without examples are listed as such and still work. Without `--rules` the command runs the examples of the built-in rules.

## Findings of your rules

They look like the built-in ones: in the text output, the JSON, the SARIF file for GitHub code scanning, the CBOM and the HTML report, and they count for the grade and for `--fail-on`. `qshift:ignore <id> <reason>` on a line, a baseline and `.qshift.yml` suppressions work for them as for every other rule.
