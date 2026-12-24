# CAWG certificates: a chosen name only, and a private identity credential

Dec 24, 2026 · Direction decided, nothing changed yet

A consent signed with a CAWG certificate carries the certificate in the file, where anyone can read it. So the
certificate is to hold only a name, which the person writes themselves: their own, or a pseudonym such as a stage name.
No email address and no date of birth.

**Idea for later:** the certificate authority also gives the person a W3C credential with more in it, such as their
verified name and date of birth.

| | Certificate | W3C identity credential |
|---|---|---|
| Name | As the person wrote it ("Snoop Dog") | As the CA verified it |
| Date of birth | No | Yes |
| Where it goes | In every file its holder signs | In the person's wallet, shown when they choose, one field at a time |
| What it proves | The same key signed; the CA knows who holds it | Who they are |

The consent format works with both: a certificate needs no email (`certificates_need_no_email` in
[tests/multi_party.rs](../tests/multi_party.rs)), and a receiver can already sign with an identity credential instead, if
the verifier trusts the CA as an issuer of them.

## What has to change

| Where | Today |
|---|---|
| `ca-example-cawg` | Puts the verified email in the certificate (`src/ca.rs`), and its wallet tool refuses one without it (`src/wallet.rs`). An emailed code proves a mailbox, not a name or date of birth, so the CA needs another check for those, for the credential |
| NotSSL (`crates/cert-site`) | The same, but it already checks a name and date of birth against its mock records |
| CAWG Certificate Enrollment 1.0 | A `participant` certificate has the email as its name and its `rfc822Name` |
| Consent-O-Tron, trust registry | Sign people in, and give permissions, by the certificate's email |
| CAWG Sign-off 1.0, did-com-o-tron, credo-cawg, Open Wallet Tauri | `direct` consent and delegations name a person by `mailto:`, and match it with the certificate's email |
| Utopia Film Registry | Shows the signer's email |

The email is still needed to reach people. It moves from the certificate to the CA's and the registry's own records.

## To settle when the CA is changed

- **Anyone can write "Tom Hanks".** The verifier now says a certificate's name is "vouched for by" the CA. For a name
  the person wrote, it must say so instead: "calls themselves Snoop Dog; the CA knows who they are". The certificate
  should mark such a name with the X.509 `pseudonym` field, and the CA needs a rule for names of well-known people and
  for two people who choose the same one.
- **Check the person first.** A pseudonym is worth something only if the CA verified who is behind it, and keeps that
  private.
- **The CAWG certificate policy allows pseudonyms, but not any the person likes.** For an individual, it must be a unique
  identifier the CA picks, or one verified from government documents (`naming.adoc`). Self-chosen names need a change
  there, or uniqueness rules that make the chosen name the CA's pick.
- **Use different keys.** If the certificate and the identity credential share a key, showing the credential once ties
  the pseudonym to the real name for good. The CA can confirm in private that both belong to one person.
- **Which format for the credential?** `ecdsa-sd-2023`, as the Utopia Citizen Card has, lets the holder show one field,
  and the verifier here and Open Wallet Tauri already handle it. An "over 18" field would avoid showing the date of birth.
