# Design draft: pehle maal, key par paisa

Status: sirf design. Kuch bana ya test nahi hua.

## Aaj kya toota hai (core 4234568, code padh kar)
- `raise_dispute` buyer ka diya hash check nahi karta.
- `counter_dispute` sirf ek chunk dekhta hai, phir seller ko paisa.
- `Active` expire hone par paisa seller ko.
- Provider bina payment check kiye plain data serve karta hai.

## Naya flow
| Kadam | Kaun | Kya | Time par na ho to |
|---|---|---|---|
| 1 register | seller | `enc_root`, `plain_root`, `key_hash`, chunks, price | - |
| 2 download | buyer | poori encrypted file aur leaf hashes, dono root check | koi paisa nahi laga |
| 3 lock | buyer | escrow | commitment expire, koi paisa nahi laga |
| 4 reveal | seller | key chain par; chain `key_hash` se milata hai | **buyer ko refund** |
| 5 check | buyer | decrypt karke verify; sahi ho to close | **seller ko paisa** |
| 5b fraud | buyer | ek galat chunk ka saboot | saboot sahi to **buyer ko refund** |

## Encryption
- Har deal ki nayi random key `k`.
- `C_i = P_i XOR stream(k, i)`, stream `blake2_256(k, i, j)` se. Chain ise khud bana sakti hai.
- Plain leaf salted: `h_i = blake2_256(salt_i, P_i)`, `salt_i = blake2_256(k, "salt", i)`. Bina salt ke buyer CSV rows jaisa data hash se guess kar sakta hai.

## Fraud proof
Buyer deta hai: `i`, `C_i` (max 1024 bytes), `C_i` ka proof `enc_root` mein, `h_i` ka proof `plain_root` mein.
Chain `k` se `C_i` kholti hai aur salted hash nikalti hai. `h_i` se alag ho to refund, warna call fail.

`counter_dispute` aur `finalize_dispute` ki zaroorat nahi rehti. Seller ko jawab nahi dena padta, kyunki saboot khud bolta hai.

## Ye kya hal NAHI karta
- Seller shuru se kachre ka `plain_root` register kare, to fraud proof nahi banega. Iske liye listing mein `plain_root` ya sample chahiye. Data ki quality chain tay nahi kar sakti.
- Key public hoti hai. Jiske paas encrypted file hai wo khol sakta hai.
- Fraud proof ka chunk chain par public ho jata hai.
- Buyer ka agent check window mein offline raha to paisa seller ko.
- Buyer download karke lock na kare, to seller ka bandwidth gaya.

## Phone aur aam user
- Encrypted file kisi bhi storage par rakhi ja sakti hai, seller ko apna server nahi chahiye.
- Seller ko reveal ke liye, buyer ko check ke liye online hona padega. Phone background mein so jata hai, to agent kahan chalega ye alag sawal hai.

## Abhi tay karna baaki
1. Reveal aur check window kitne block. Meri shuruaati salah: reveal 1 ghanta, check 24 ghante.
2. Fees kaun dega.
3. Leaf hashes ki list bade data par kitni badi hogi.
4. Weight aur fee: fraud proof ko benchmark karna.
5. Purane commitments: pre-testnet hai to naya chain state, migration nahi (confirm karna hai).

## Banane ka kram
1. Pallet aur uske tests (har timeout aur jhootha proof).
2. Core client: encrypt, reveal, fraud proof.
3. Market: provider encrypted bytes serve kare, indexer naye events.
4. Runtime: dono taraf automatic.
