## 🛡️ Cryptographic Bill of Materials (CBOM) & PQC Migration Assessment

**Format**: CycloneDX (v1.6) | **First-Party Code Crypto Assets**: 33 | **Total Tracked Crypto Assets**: 38

### 📊 Post-Quantum Migration Scorecard

| Metric | Count | Migration Status |
|---|---|---|
| **Post-Quantum Ready (PQC)** | **8** | 🟢 Quantum-Resistant (NIST FIPS 203/204/205) |
| **Quantum-Vulnerable (Backlog)** | **16** | 🔴 At Risk of 'Harvest Now, Decrypt Later' |
| **Classical Symmetric / Digest** | **14** | 🟡 Classical Security (Requires AES-256 / SHA-256+) |
| **Asymmetric PQC Migration Progress** | **33.3%** | (8 of 24 asymmetric/vulnerable primitives migrated) |

### 🎯 Cryptographic Supply Chain Coverage & Confidence

| Evaluation Layer | Coverage / Status | Audit Confidence Assessment |
|---|---|---|
| **First-Party Code (`src/`, `scripts/`)** | **100% Audited** (33 Crypto Primitive(s) Inventoried across Configuration (10), PowerShell (78), Python (365), Shell (146)) | 🟢 **HIGH** (Direct AST & SAST verified) |
| **Third-Party Supply Chain** | **93.5%** (29 of 31 dependencies cataloged) | 🟢 HIGH (Known profiles assimilated) |
| **Overall Audit Confidence Score** | **93.8%** | 🟢 HIGH (2 unassimilated supply chain dependencies) |

| **System OS Inventory** | **Pending Update** | 🟡 **Warning** (Local OS crypto components not yet inventoried) |

### ✅ Post-Quantum Ready Assets

| Component Name | Primitive | Key/Parameter Set | PQC Standard | Provenance / Location(s) |
|---|---|---|---|---|
| `ML-DSA-65` | signature | 65 | ML-DSA (FIPS 204) | First-Party Code (SAST/AST)<br>`gatekeeper/app/signer.py:1`<br>`gatekeeper/app/signer.py:14`<br>`gatekeeper/app/signer.py:24`<br>`gatekeeper/app/signer.py:27`<br>`gatekeeper/app/signer.py:31`<br>`gatekeeper/app/signer.py:34`<br>`gatekeeper/app/signer.py:38`<br>`gatekeeper/app/signer.py:75`<br>`gatekeeper/app/signer.py:80`<br>`gatekeeper/app/signer.py:81`<br>`gatekeeper/app/signer.py:82`<br>`gatekeeper/app/signer.py:85`<br>`gatekeeper/app/signer.py:102`<br>`gatekeeper/app/signer.py:103`<br>`gatekeeper/app/signer.py:108`<br>`gatekeeper/app/signer.py:114`<br>`gatekeeper/app/signer.py:116`<br>`gatekeeper/app/signer.py:130`<br>`gatekeeper/app/signer.py:138`<br>`gatekeeper/app/storage.py:88`<br>`gatekeeper/app/storage.py:93`<br>`gatekeeper/app/storage.py:111`<br>`gatekeeper/app/storage.py:143`<br>`gatekeeper/app/storage.py:150`<br>`gatekeeper/app/crypto_risk.py:36`<br>`gatekeeper/app/crypto_risk.py:75`<br>`gatekeeper/app/crypto_risk.py:92`<br>`gatekeeper/app/crypto_risk.py:93`<br>`gatekeeper/app/crypto_risk.py:104`<br>`gatekeeper/app/crypto_risk.py:268`<br>`gatekeeper/app/crypto_risk.py:473`<br>`gatekeeper/app/crypto_risk.py:1076`<br>`gatekeeper/app/remediation.py:30`<br>`gatekeeper/app/remediation.py:37`<br>`gatekeeper/app/remediation.py:40`<br>`gatekeeper/app/remediation.py:43`<br>`gatekeeper/app/remediation.py:251`<br>`gatekeeper/app/bom_generator.py:108`<br>`gatekeeper/app/bom_generator.py:273`<br>`gatekeeper/app/bom_generator.py:276`<br>`gatekeeper/app/config.py:215`<br>`gatekeeper/app/config.py:219`<br>`gatekeeper/app/config.py:223`<br>`gatekeeper/app/main.py:130`<br>`gatekeeper/app/main.py:699`<br>`gatekeeper/app/main.py:899`<br>`gatekeeper/app/main.py:930`<br>`gatekeeper/app/main.py:1042`<br>`gatekeeper/app/main.py:1081`<br>`gatekeeper/app/main.py:1127`<br>`gatekeeper/app/main.py:1861`<br>`gatekeeper/app/main.py:1864`<br>`gatekeeper/app/main.py:1867`<br>`gatekeeper/app/main.py:1889`<br>`gatekeeper/app/main.py:1890`<br>`gatekeeper/app/main.py:1894`<br>`gatekeeper/app/main.py:1950`<br>`gatekeeper/app/main.py:1953`<br>`gatekeeper/app/main.py:1956`<br>`gatekeeper/app/main.py:1986`<br>`gatekeeper/app/main.py:1987`<br>`gatekeeper/app/main.py:1991`<br>`gatekeeper/app/main.py:2042`<br>`gatekeeper/app/main.py:2045`<br>`gatekeeper/app/main.py:2048`<br>`gatekeeper/app/main.py:2099`<br>`gatekeeper/app/main.py:2100`<br>`gatekeeper/app/main.py:2104`<br>`gatekeeper/app/main.py:2113`<br>`gatekeeper/app/main.py:2498`<br>`gatekeeper/app/main.py:2523`<br>`gatekeeper/app/main.py:2842`<br>`gatekeeper/app/main.py:2894`<br>`gatekeeper/app/main.py:3577`<br>`gatekeeper/app/main.py:3919`<br>`gatekeeper/app/main.py:3920`<br>`gatekeeper/app/main.py:4153`<br>`gatekeeper/app/main.py:4157`<br>`gatekeeper/app/main.py:4160`<br>`gatekeeper/app/main.py:4164`<br>`gatekeeper/app/main.py:4168`<br>`gatekeeper/app/main.py:4170`<br>`gatekeeper/app/main.py:4172`<br>`gatekeeper/app/main.py:4294`<br>`gatekeeper/app/main.py:4297`<br>`gatekeeper/app/main.py:4300`<br>`gatekeeper/app/main.py:4320`<br>`gatekeeper/app/main.py:4321`<br>`gatekeeper/app/main.py:4325`<br>`gatekeeper/app/main.py:4421`<br>`gatekeeper/app/main.py:4424`<br>`gatekeeper/app/main.py:4427`<br>`gatekeeper/app/main.py:4450`<br>`gatekeeper/app/main.py:4451`<br>`gatekeeper/app/main.py:4455`<br>`gatekeeper/app/main.py:4648`<br>`gatekeeper/app/main.py:4670`<br>`gatekeeper/app/main.py:4724`<br>`gatekeeper/app/main.py:5144`<br>`gatekeeper/app/main.py:5261`<br>`gatekeeper/app/main.py:5263`<br>`gatekeeper/app/main.py:5265`<br>`gatekeeper/app/main.py:5269`<br>`gatekeeper/app/main.py:5430`<br>`gatekeeper/app/main.py:5431`<br>`gatekeeper/app/main.py:5432`<br>`gatekeeper/app/main.py:5436`<br>`gatekeeper/app/main.py:5447`<br>`gatekeeper/app/main.py:5453`<br>`gatekeeper/app/scan_report.py:486`<br>`gatekeeper/app/policy_errors.py:37`<br>`gatekeeper/app/policy_errors.py:45`<br>`gatekeeper/app/policy_errors.py:48`<br>`gatekeeper/app/policy_errors.py:51`<br>`scripts/generate_signing_keys.sh:52`<br>`scripts/generate_signing_keys.sh:56`<br>`scripts/generate_signing_keys.sh:57`<br>`scripts/generate_signing_keys.sh:62`<br>`scripts/generate_signing_keys.sh:63`<br>`scripts/generate_signing_keys.sh:64`<br>`scripts/generate_signing_keys.sh:65`<br>`scripts/generate_signing_keys.sh:66`<br>`scripts/generate_signing_keys.sh:71`<br>`scripts/verify_e2e_pipeline.sh:183`<br>`scripts/verify_e2e_pipeline.sh:184`<br>`scripts/verify_e2e_pipeline.sh:187`<br>`scripts/verify_e2e_pipeline.sh:188`<br>`scripts/verify_e2e_pipeline.sh:189`<br>`scripts/demo_container_acquisition_oras.ps1:16`<br>`scripts/demo_container_acquisition_oras.ps1:694`<br>`scripts/demo_container_acquisition_oras.ps1:1000`<br>`scripts/demo_container_acquisition_oras.ps1:1091`<br>`scripts/demo_container_acquisition_oras.ps1:1096`<br>`scripts/demo_container_acquisition_oras.ps1:1101`<br>`scripts/demo_container_acquisition_oras.ps1:1103`<br>`scripts/demo_container_acquisition_oras.ps1:1105`<br>`scripts/demo_container_acquisition_oras.ps1:1106`<br>`scripts/demo_container_acquisition_oras.ps1:1108`<br>`scripts/demo_container_acquisition_oras.ps1:1126`<br>`scripts/demo_container_acquisition_oras.ps1:1203`<br>`scripts/demo_container_acquisition_oras.ps1:1207`<br>`scripts/demo_container_acquisition_oras.ps1:1209`<br>`scripts/demo_container_acquisition_oras.ps1:1210`<br>`scripts/demo_container_acquisition_oras.ps1:1213`<br>`scripts/demo_container_acquisition_oras.ps1:1215`<br>`scripts/demo_container_acquisition_oras.ps1:1226`<br>`scripts/demo_container_acquisition_oras.ps1:1228`<br>`scripts/demo_container_acquisition_oras.ps1:1235`<br>`scripts/nas_entrypoint.sh:22`<br>`scripts/nas_entrypoint.sh:40`<br>`scripts/catalog_storage.py:13`<br>`scripts/catalog_storage.py:46`<br>`scripts/catalog_storage.py:103`<br>`scripts/catalog_storage.py:131`<br>`scripts/catalog_storage.py:154`<br>`scripts/catalog_frontend.py:291`<br>`scripts/catalog_frontend.py:293`<br>`scripts/catalog_frontend.py:391`<br>`scripts/demo_container_acquisition_oras.sh:639`<br>`scripts/demo_container_acquisition_oras.sh:917`<br>`scripts/demo_container_acquisition_oras.sh:1043`<br>`scripts/demo_container_acquisition_oras.sh:1047`<br>`scripts/demo_container_acquisition_oras.sh:1051`<br>`scripts/demo_container_acquisition_oras.sh:1053`<br>`scripts/demo_container_acquisition_oras.sh:1055`<br>`scripts/demo_container_acquisition_oras.sh:1056`<br>`scripts/demo_container_acquisition_oras.sh:1058`<br>`scripts/demo_container_acquisition_oras.sh:1082`<br>`scripts/demo_container_acquisition_oras.sh:1138`<br>`scripts/demo_container_acquisition_oras.sh:1141`<br>`scripts/demo_container_acquisition_oras.sh:1143`<br>`scripts/demo_container_acquisition_oras.sh:1144`<br>`scripts/demo_container_acquisition_oras.sh:1146`<br>`scripts/demo_container_acquisition_oras.sh:1148`<br>`scripts/demo_container_acquisition_oras.sh:1159`<br>`scripts/demo_container_acquisition_oras.sh:1167`<br>`scripts/demo_software_component_oras.sh:621`<br>`scripts/demo_software_component_oras.sh:623`<br>`scripts/demo_software_component_oras.sh:675`<br>`scripts/demo_software_component_oras.sh:878`<br>`scripts/demo_software_component_oras.sh:911`<br>`scripts/demo_software_component_oras.sh:957`<br>`scripts/demo_software_component_oras.sh:959`<br>`scripts/demo_software_component_oras.sh:962`<br>`scripts/demo_software_component_oras.sh:965`<br>`scripts/demo_software_component_oras.sh:967`<br>`scripts/demo_software_component_oras.sh:969`<br>`scripts/demo_software_component_oras.sh:970`<br>`scripts/demo_software_component_oras.sh:1008`<br>`scripts/demo_software_component_oras.sh:1016`<br>`scripts/demo_software_component_oras.ps1:15`<br>`scripts/demo_software_component_oras.ps1:441`<br>`scripts/demo_software_component_oras.ps1:443`<br>`scripts/demo_software_component_oras.ps1:469`<br>`scripts/demo_software_component_oras.ps1:656`<br>`scripts/demo_software_component_oras.ps1:683`<br>`scripts/demo_software_component_oras.ps1:685`<br>`scripts/demo_software_component_oras.ps1:687`<br>`scripts/demo_software_component_oras.ps1:690`<br>`scripts/demo_software_component_oras.ps1:692`<br>`scripts/demo_software_component_oras.ps1:694`<br>`scripts/demo_software_component_oras.ps1:695`<br>`scripts/demo_software_component_oras.ps1:713`<br>`scripts/demo_software_component_oras.ps1:719`<br>`scripts/trusted_container_demo.sh:54`<br>`scripts/trusted_container_demo.sh:110`<br>`scripts/trusted_container_demo.sh:114`<br>`scripts/trusted_container_demo.sh:120`<br>`scripts/trusted_container_demo.sh:249`<br>`scripts/trusted_container_demo.sh:250`<br>`scripts/trusted_container_demo.sh:251`<br>`scripts/trusted_container_demo.sh:252`<br>`scripts/trusted_container_demo.sh:253`<br>`scripts/trusted_container_demo.sh:322`<br>`scripts/trusted_container_demo.sh:328`<br>`scripts/trusted_container_demo.sh:359`<br>`scripts/trusted_container_demo.sh:360`<br>`scripts/trusted_container_demo.sh:361`<br>`scripts/trusted_container_demo.sh:367`<br>`scripts/trusted_container_demo.sh:371`<br>`scripts/trusted_container_demo.sh:385`<br>`scripts/trusted_container_demo.sh:388`<br>`scripts/trusted_container_demo.sh:408`<br>`scripts/trusted_container_demo.sh:409`<br>`scripts/trusted_container_demo.sh:412`<br>`client-templates/github-actions-verify-component.yml:45`<br>`client-templates/github-actions-verify-component.yml:105`<br>`client-templates/github-actions-verify-component.yml:158`<br>`client-templates/github-actions-verify-component.yml:286`<br>`client-templates/github-actions-verify-component.yml:329`<br>`client-templates/github-actions-verify-component.yml:361`<br>`client-templates/pqc-verify.py:60`<br>`client-templates/pqc-verify.py:63`<br>`client-templates/pqc-verify.py:73` |
| `ML-DSA-44` | signature | 44 | ML-DSA (FIPS 204) | First-Party Code (SAST/AST)<br>`gatekeeper/app/crypto_risk.py:35`<br>`gatekeeper/app/crypto_risk.py:76`<br>`gatekeeper/app/crypto_risk.py:266`<br>`gatekeeper/app/bom_generator.py:116`<br>`gatekeeper/app/bom_generator.py:275` |
| `ML-DSA-87` | signature | 87 | ML-DSA (FIPS 204) | First-Party Code (SAST/AST)<br>`gatekeeper/app/crypto_risk.py:37`<br>`gatekeeper/app/crypto_risk.py:74`<br>`gatekeeper/app/crypto_risk.py:270`<br>`gatekeeper/app/crypto_risk.py:608`<br>`gatekeeper/app/bom_generator.py:100`<br>`gatekeeper/app/bom_generator.py:274` |
| `X25519MLKEM768` | kem | X25519+ML-KEM-768 | Hybrid X25519+ML-KEM-768 (FIPS 203) | First-Party Code (SAST/AST)<br>`gatekeeper/app/crypto_risk.py:70`<br>`gatekeeper/app/bom_generator.py:68` |
| `ML-KEM-1024` | kem | 1024 | ML-KEM (FIPS 203) | First-Party Code (SAST/AST)<br>`gatekeeper/app/crypto_risk.py:71`<br>`gatekeeper/app/crypto_risk.py:608`<br>`gatekeeper/app/bom_generator.py:76`<br>`gatekeeper/app/bom_generator.py:270` |
| `ML-KEM-768` | kem | 768 | ML-KEM (FIPS 203) | First-Party Code (SAST/AST)<br>`gatekeeper/app/crypto_risk.py:72`<br>`gatekeeper/app/crypto_risk.py:92`<br>`gatekeeper/app/crypto_risk.py:93`<br>`gatekeeper/app/crypto_risk.py:105`<br>`gatekeeper/app/crypto_risk.py:1076`<br>`gatekeeper/app/bom_generator.py:84`<br>`gatekeeper/app/bom_generator.py:269`<br>`gatekeeper/app/bom_generator.py:272`<br>`scripts/demo_container_acquisition_oras.ps1:1000`<br>`scripts/demo_container_acquisition_oras.sh:917`<br>`scripts/demo_software_component_oras.sh:911`<br>`scripts/demo_software_component_oras.ps1:656` |
| `ML-KEM-512` | kem | 512 | ML-KEM (FIPS 203) | First-Party Code (SAST/AST)<br>`gatekeeper/app/crypto_risk.py:73`<br>`gatekeeper/app/bom_generator.py:92`<br>`gatekeeper/app/bom_generator.py:271` |
| `SLH-DSA` | signature | 128s/256f | ML-DSA (FIPS 204) | First-Party Code (SAST/AST)<br>`gatekeeper/app/crypto_risk.py:77`<br>`gatekeeper/app/bom_generator.py:124` |

### ⚠️ Quantum-Vulnerable Assets & Remediation Plan

| Component / Algorithm | Type / Primitive | Key Length / Curve | Recommended Target | Provenance / Context |
|---|---|---|---|---|
| **`RSA-2048`**<br><sub>RSA-2048</sub> | algorithm / signature | 2048 | **ML-KEM-768 / Kyber (FIPS 203)** | First-Party Code (SAST/AST)<br>`gatekeeper/app/signer.py:191`<br><sub><code>"Key-Type: RSA\n"</code></sub><br><br>`gatekeeper/app/crypto_risk.py:84`<br><sub><code>{"RSA", "ECDSA", "ECDH-X25519", "Ed25519", "Diffie-Hellman"}</code></sub><br><br>`gatekeeper/app/crypto_risk.py:242`<br><sub><code>return f"RSA-{bits}", bits</code></sub><br><br>`gatekeeper/app/crypto_risk.py:243`<br><sub><code>return "RSA", 0</code></sub><br><br>`gatekeeper/app/crypto_risk.py:508`<br><sub><code>if (ktype.startswith("RSA-") and cert["key_bits"] < 2048) or ktype.startswith("DSA"):</code></sub><br><br>`gatekeeper/app/crypto_risk.py:663`<br><sub><code>allows_small_rsa = "RSA KEYSIZE < 1024" in cert_disabled.upper() and "RSA KEYSIZE < 2048" not in cert_disabled.upper()</code></sub><br><br>`gatekeeper/app/crypto_risk.py:845`<br><sub><code>"title": f"{cert_summary['weak_key_count']} certificate(s) with weak public keys (<2048-bit RSA or DSA)",</code></sub><br><br>`gatekeeper/app/crypto_risk.py:970`<br><sub><code>"detail": f"{jf['location']} specifies 'RSA keySize < 1024' rather than '< 2048'.",</code></sub><br><br>`gatekeeper/app/crypto_risk.py:1018`<br><sub><code>f"{cert_summary['total_unique'] - cert_summary.get('pqc_root_count', 0)} classical RSA/ECDSA trust anchors"</code></sub><br><br>`gatekeeper/app/bom_generator.py:133`<br><sub><code>"pattern": r"\b(?:RSA[-_]?PSS\|RS256\|RS384\|RS512\|RSAKey\|RSAPublicKey\|RSAPrivateKey\|RSA/ECB\|SHA256withRSA\|rsa\.generate_pr</code></sub><br><br>`gatekeeper/app/bom_generator.py:280`<br><sub><code>(b"SHA256withRSA", "RSA"),</code></sub><br><br>`scripts/generate_mtls_keys.sh:12`<br><sub><code>openssl req -x509 -newkey rsa:4096 -sha384 -days 3650 -nodes \</code></sub><br><br>`scripts/generate_mtls_keys.sh:21`<br><sub><code>openssl req -newkey rsa:4096 -sha384 -nodes \</code></sub><br><br>`scripts/generate_signing_keys.sh:33`<br><sub><code>Key-Type: RSA</code></sub> |
| **`ECDSA-P256`**<br><sub>ECDSA-P256</sub> | algorithm / signature | secp256r1 | **ML-DSA-65 / Dilithium (FIPS 204)** | First-Party Code (SAST/AST)<br>`gatekeeper/app/crypto_risk.py:25`<br><sub><code>"1.2.840.10045.4.1": ("sha1", "ecdsa-with-SHA1"),</code></sub><br><br>`gatekeeper/app/crypto_risk.py:26`<br><sub><code>"1.2.840.10045.4.3.1": ("sha224", "ecdsa-with-SHA224"),</code></sub><br><br>`gatekeeper/app/crypto_risk.py:27`<br><sub><code>"1.2.840.10045.4.3.2": ("sha256", "ecdsa-with-SHA256"),</code></sub><br><br>`gatekeeper/app/crypto_risk.py:28`<br><sub><code>"1.2.840.10045.4.3.3": ("sha384", "ecdsa-with-SHA384"),</code></sub><br><br>`gatekeeper/app/crypto_risk.py:29`<br><sub><code>"1.2.840.10045.4.3.4": ("sha512", "ecdsa-with-SHA512"),</code></sub><br><br>`gatekeeper/app/crypto_risk.py:41`<br><sub><code>"1.2.840.10045.3.1.7": ("secp256r1", 256),</code></sub><br><br>`gatekeeper/app/bom_generator.py:279`<br><sub><code>(b"ECDSA", "ECDSA"),</code></sub> |
| **`Ed25519`**<br><sub>Ed25519</sub> | algorithm / signature | 25519 | **ML-DSA-65 / Dilithium (FIPS 204)** | First-Party Code (SAST/AST)<br>`gatekeeper/app/crypto_risk.py:33`<br><sub><code>"1.3.101.112": ("ed25519", "Ed25519"),</code></sub><br><br>`gatekeeper/app/crypto_risk.py:34`<br><sub><code>"1.3.101.113": ("ed448", "Ed448"),</code></sub><br><br>`gatekeeper/app/crypto_risk.py:262`<br><sub><code>return "Ed25519", 256</code></sub><br><br>`gatekeeper/app/crypto_risk.py:264`<br><sub><code>return "Ed448", 448</code></sub><br><br>`gatekeeper/app/bom_generator.py:157`<br><sub><code>"pattern": r"\b(?:Ed25519PrivateKey\|Ed25519PublicKey\|Ed25519\|EdDSA)\b",</code></sub><br><br>`gatekeeper/app/bom_generator.py:278`<br><sub><code>(b"Ed25519", "Ed25519"),</code></sub> |
| **`ECDSA-P384`**<br><sub>ECDSA-P384</sub> | algorithm / signature | secp384r1 | **ML-DSA-65 / Dilithium (FIPS 204)** | First-Party Code (SAST/AST)<br>`gatekeeper/app/crypto_risk.py:42`<br><sub><code>"1.3.132.0.34": ("secp384r1", 384),</code></sub><br><br>`gatekeeper/app/bom_generator.py:141`<br><sub><code>"pattern": r"\b(?:ECDSA\|ES256\|ES384\|ES512\|SHA256withECDSA\|ECPublicKey\|ECPrivateKey\|ec\.ECDSA\|SECP256R1\|SECP384R1\|prime25</code></sub> |
| **`ECDSA-P521`**<br><sub>ECDSA-P521</sub> | algorithm / signature | secp521r1 | **ML-DSA-65 / Dilithium (FIPS 204)** | First-Party Code (SAST/AST)<br>`gatekeeper/app/crypto_risk.py:43`<br><sub><code>"1.3.132.0.35": ("secp521r1", 521),</code></sub> |
| **`ECDSA-secp256k1`**<br><sub>ECDSA-secp256k1</sub> | algorithm / signature | secp256k1 | **ML-DSA-65 / Dilithium (FIPS 204)** | First-Party Code (SAST/AST)<br>`gatekeeper/app/crypto_risk.py:44`<br><sub><code>"1.3.132.0.10": ("secp256k1", 256),</code></sub> |
| **`ECDH-X25519`**<br><sub>ECDH-X25519</sub> | algorithm / key-agreement | 25519 | **ML-KEM-768 / Kyber (FIPS 203)** | First-Party Code (SAST/AST)<br>`gatekeeper/app/crypto_risk.py:84`<br><sub><code>{"RSA", "ECDSA", "ECDH-X25519", "Ed25519", "Diffie-Hellman"}</code></sub><br><br>`gatekeeper/app/bom_generator.py:149`<br><sub><code>"pattern": r"\b(?:ECDH\|ec\.ECDH\|X25519PrivateKey\|X25519PublicKey\|X25519)\b",</code></sub><br><br>`gatekeeper/app/bom_generator.py:277`<br><sub><code>(b"X25519", "ECDH-X25519"),</code></sub> |
| **`TLS-1.0/1.1-Deprecated`**<br><sub>TLS-1.0/1.1-Deprecated</sub> | protocol / protocol | v1.1 | **TLS 1.3 with X25519MLKEM768 (RFC 8446 / FIPS 203)** | First-Party Code (SAST/AST)<br>`gatekeeper/app/crypto_risk.py:613`<br><sub><code>if min_proto and min_proto.strip().lower() in ("sslv3", "tlsv1", "tlsv1.0", "tlsv1.1"):</code></sub><br><br>`gatekeeper/app/crypto_risk.py:659`<br><sub><code>for tok in ("SSLV3", "TLSV1", "TLSV1.1", "RC4", "DES", "3DES", "MD5", "SHA1"):</code></sub> |
| **`3DES`**<br><sub>3DES</sub> | algorithm / block-cipher | 112 | **AES-256-GCM / ChaCha20-Poly1305 (RFC 5116 / RFC 8439)** | First-Party Code (SAST/AST)<br>`gatekeeper/app/crypto_risk.py:659`<br><sub><code>for tok in ("SSLV3", "TLSV1", "TLSV1.1", "RC4", "DES", "3DES", "MD5", "SHA1"):</code></sub><br><br>`gatekeeper/app/bom_generator.py:288`<br><sub><code>(b"DESede", "Legacy-Weak-Cipher"),</code></sub> |
| **`RC4`**<br><sub>RC4</sub> | algorithm / stream-cipher | 128 | **AES-256-GCM / ChaCha20-Poly1305 (RFC 5116 / RFC 8439)** | First-Party Code (SAST/AST)<br>`gatekeeper/app/crypto_risk.py:659`<br><sub><code>for tok in ("SSLV3", "TLSV1", "TLSV1.1", "RC4", "DES", "3DES", "MD5", "SHA1"):</code></sub><br><br>`gatekeeper/app/bom_generator.py:189`<br><sub><code>"pattern": r"\b(?:DESede\|TripleDES\|3DES\|RC4\|ARC4\|AES/ECB)\b",</code></sub><br><br>`gatekeeper/app/bom_generator.py:289`<br><sub><code>(b"RC4", "Legacy-Weak-Cipher"),</code></sub><br><br>`scripts/demo_software_component_oras.sh:907`<br><sub><code>"Detecting weak ciphers (MD5/SHA-1/RC4), expired truststore certs, and PQC compiled-vs-coding gaps early." \</code></sub><br><br>`scripts/demo_software_component_oras.ps1:655`<br><sub><code>-SecurityFocus "Detecting weak ciphers (MD5/SHA-1/RC4), expired truststore certs, and PQC compiled-vs-coding gaps early.</code></sub> |
| **`Diffie-Hellman`**<br><sub>Diffie-Hellman</sub> | algorithm / key-agreement | 2048 | **ML-KEM (KEM) or ML-DSA (Signatures)** | First-Party Code (SAST/AST)<br>`gatekeeper/app/bom_generator.py:165`<br><sub><code>"pattern": r"\b(?:DiffieHellman\|DHParameterSpec\|dh\.generate_parameters)\b",</code></sub> |
| **`MD5`**<br><sub>MD5</sub> | algorithm / hash | 128 | **SHA-256 / SHA-3-256 (FIPS 180-4 / FIPS 202)** | First-Party Code (SAST/AST)<br>`gatekeeper/app/bom_generator.py:173`<br><sub><code>"pattern": r"\b(?:hashlib\.md5\|MD5\.new\|MessageDigest\.getInstance\(['\"]MD5['\"]\)\|EVP_md5)\b",</code></sub> |
| **`SHA-1`**<br><sub>SHA-1</sub> | algorithm / hash | 160 | **SHA-256 / SHA-3-256 (FIPS 180-4 / FIPS 202)** | First-Party Code (SAST/AST)<br>`gatekeeper/app/bom_generator.py:181`<br><sub><code>"pattern": r"\b(?:hashlib\.sha1\|SHA1\.new\|MessageDigest\.getInstance\(['\"]SHA-?1['\"]\)\|EVP_sha1\|HMACSHA1)\b",</code></sub> |
| **`RSA-3072`**<br><sub>RSA-3072</sub> | algorithm / signature | 3072 | **ML-KEM-768 / Kyber (FIPS 203)** | First-Party Code (SAST/AST)<br>`scripts/generate_signing_keys.sh:30`<br><sub><code>echo "[INFO] Generating RSA-3072 GPG Signing Key for ${GPG_KEY_NAME} <${GPG_KEY_EMAIL}>..."</code></sub><br><br>`scripts/verify_e2e_pipeline.sh:102`<br><sub><code>echo "  [PASS] GPG RSA-3072 key generation & idempotency verified (Fingerprint: ${FPR_FIRST})"</code></sub><br><br>`scripts/demo_container_acquisition_oras.ps1:1095`<br><sub><code>"Validate Classical RSA-3072 GPG (.asc) detached signatures offline",</code></sub><br><br>`scripts/demo_container_acquisition_oras.ps1:1135`<br><sub><code>Write-Section "3.3 Local Classical GPG (RSA-3072) Verification"</code></sub><br><br>`scripts/demo_container_acquisition_oras.sh:1046`<br><sub><code>"Validate Classical RSA-3072 GPG (.asc) detached signatures offline" \</code></sub><br><br>`scripts/demo_container_acquisition_oras.sh:1091`<br><sub><code>write_section "3.3 Local Classical GPG (RSA-3072) Verification"</code></sub><br><br>`scripts/demo_software_component_oras.sh:961`<br><sub><code>"Verify RSA-3072 GPG detached signatures offline with gpg --verify" \</code></sub><br><br>`scripts/demo_software_component_oras.sh:974`<br><sub><code>write_section "3.2 Local Classical GPG (RSA-3072) Verification"</code></sub><br><br>`scripts/demo_software_component_oras.ps1:699`<br><sub><code>Write-Section "3.2 Local Classical GPG (RSA-3072) Verification"</code></sub><br><br>`scripts/trusted_container_demo.sh:108`<br><sub><code>SIG_MODE_LABEL="Classical PGP/GPG Only (RSA-3072 .asc)"</code></sub><br><br>`scripts/trusted_container_demo.sh:320`<br><sub><code>echo "${PREFIX}    ├── Classical GPG (RSA-3072 .asc, $(human_size "${GPG_SIG_SIZE}"))"</code></sub><br><br>`scripts/trusted_container_demo.sh:325`<br><sub><code>echo "${PREFIX}    └── Classical GPG (RSA-3072 .asc, $(human_size "${GPG_SIG_SIZE}"))"</code></sub><br><br>`scripts/trusted_container_demo.sh:376`<br><sub><code>echo "  Verifying classical GPG (RSA-3072) detached signatures:"</code></sub> |
| **`certifi (Certifi Mozilla Root CA Bundle (RSA-2048/4096 & ECDSA P-256/P-384))`**<br><sub>RSA-2048 / ECDSA-P256</sub> | certificate / certificate | 2048-4096 | **Track Mozilla CA program transition to ML-DSA / SLH-DSA root trust anchors** | Assimilated Upstream CBOM: Certifi Mozilla CA Root Bundle<br>`Dependency: certifi@2025.1.31` |
| **`redis (Database TLS & Public Key Handshake)`**<br><sub>RSA-2048 / ECDSA-P256</sub> | signature / signature | 2048 / 256 | **Require TLS 1.3 with hybrid PQC key exchange on database connections** | Assimilated Upstream CBOM: Database Authentication & TLS Protocol Specification<br>`Dependency: redis@8.2.0` |

### 🔒 Classical Symmetric & Digest Assets

| Component Name | Primitive | Key Length | Quantum Resistance Assessment | Provenance / Location(s) |
|---|---|---|---|---|
| `SHA-256` | hash | 256 | Quantum-Resistant (Grover's proof) | First-Party Code (SAST/AST)<br>`gatekeeper/app/signer.py:91`<br>`gatekeeper/app/signer.py:93`<br>`gatekeeper/app/signer.py:312`<br>`gatekeeper/app/signer.py:337`<br>`gatekeeper/app/storage.py:21`<br>`gatekeeper/app/storage.py:65`<br>`gatekeeper/app/storage.py:74`<br>`gatekeeper/app/storage.py:115`<br>`gatekeeper/app/storage.py:116`<br>`gatekeeper/app/storage.py:136`<br>`gatekeeper/app/storage.py:146`<br>`gatekeeper/app/storage.py:154`<br>`gatekeeper/app/crypto_risk.py:20`<br>`gatekeeper/app/crypto_risk.py:27`<br>`gatekeeper/app/crypto_risk.py:31`<br>`gatekeeper/app/crypto_risk.py:62`<br>`gatekeeper/app/crypto_risk.py:218`<br>`gatekeeper/app/crypto_risk.py:220`<br>`gatekeeper/app/crypto_risk.py:336`<br>`gatekeeper/app/virtual_repo.py:55`<br>`gatekeeper/app/virtual_repo.py:56`<br>`gatekeeper/app/virtual_repo.py:59`<br>`gatekeeper/app/virtual_repo.py:60`<br>`gatekeeper/app/virtual_repo.py:71`<br>`gatekeeper/app/virtual_repo.py:110`<br>`gatekeeper/app/virtual_repo.py:159`<br>`gatekeeper/app/virtual_repo.py:173`<br>`gatekeeper/app/virtual_repo.py:205`<br>`gatekeeper/app/virtual_repo.py:206`<br>`gatekeeper/app/remediation.py:31`<br>`gatekeeper/app/bom_generator.py:214`<br>`gatekeeper/app/bom_generator.py:283`<br>`gatekeeper/app/bom_generator.py:919`<br>`gatekeeper/app/bom_generator.py:1095`<br>`gatekeeper/app/bom_generator.py:1096`<br>`gatekeeper/app/bus.py:194`<br>`gatekeeper/app/main.py:1114`<br>`gatekeeper/app/main.py:1121`<br>`gatekeeper/app/main.py:1140`<br>`gatekeeper/app/main.py:1148`<br>`gatekeeper/app/main.py:1272`<br>`gatekeeper/app/main.py:1292`<br>`gatekeeper/app/main.py:1335`<br>`gatekeeper/app/main.py:1376`<br>`gatekeeper/app/main.py:1405`<br>`gatekeeper/app/main.py:1422`<br>`gatekeeper/app/main.py:1868`<br>`gatekeeper/app/main.py:1902`<br>`gatekeeper/app/main.py:1913`<br>`gatekeeper/app/main.py:1957`<br>`gatekeeper/app/main.py:1999`<br>`gatekeeper/app/main.py:2010`<br>`gatekeeper/app/main.py:2049`<br>`gatekeeper/app/main.py:2081`<br>`gatekeeper/app/main.py:2224`<br>`gatekeeper/app/main.py:2225`<br>`gatekeeper/app/main.py:2233`<br>`gatekeeper/app/main.py:2248`<br>`gatekeeper/app/main.py:2249`<br>`gatekeeper/app/main.py:2258`<br>`gatekeeper/app/main.py:2285`<br>`gatekeeper/app/main.py:2286`<br>`gatekeeper/app/main.py:2295`<br>`gatekeeper/app/main.py:3571`<br>`gatekeeper/app/main.py:3927`<br>`gatekeeper/app/main.py:4301`<br>`gatekeeper/app/main.py:4428`<br>`gatekeeper/app/main.py:4653`<br>`gatekeeper/app/main.py:4725`<br>`gatekeeper/app/main.py:4768`<br>`gatekeeper/app/main.py:5139`<br>`gatekeeper/app/main.py:5146`<br>`gatekeeper/app/main.py:5209`<br>`gatekeeper/app/main.py:5237`<br>`gatekeeper/app/main.py:5249`<br>`gatekeeper/app/main.py:5270`<br>`gatekeeper/app/advisories.py:481`<br>`gatekeeper/app/advisories.py:483`<br>`gatekeeper/app/scan_report.py:317`<br>`gatekeeper/app/scan_report.py:369`<br>`gatekeeper/app/policy_errors.py:38`<br>`scripts/generate_signing_keys.sh:72`<br>`scripts/generate_signing_keys.sh:74`<br>`scripts/verify_e2e_pipeline.sh:166`<br>`scripts/verify_e2e_pipeline.sh:175`<br>`scripts/verify_e2e_pipeline.sh:177`<br>`scripts/verify_e2e_pipeline.sh:180`<br>`scripts/demo_container_acquisition_oras.ps1:489`<br>`scripts/demo_container_acquisition_oras.ps1:490`<br>`scripts/demo_container_acquisition_oras.ps1:567`<br>`scripts/demo_container_acquisition_oras.ps1:819`<br>`scripts/demo_container_acquisition_oras.ps1:823`<br>`scripts/demo_container_acquisition_oras.ps1:824`<br>`scripts/demo_container_acquisition_oras.ps1:825`<br>`scripts/demo_container_acquisition_oras.ps1:835`<br>`scripts/demo_container_acquisition_oras.ps1:837`<br>`scripts/demo_container_acquisition_oras.ps1:841`<br>`scripts/demo_container_acquisition_oras.ps1:844`<br>`scripts/demo_container_acquisition_oras.ps1:846`<br>`scripts/demo_container_acquisition_oras.ps1:922`<br>`scripts/demo_container_acquisition_oras.ps1:926`<br>`scripts/demo_container_acquisition_oras.ps1:927`<br>`scripts/demo_container_acquisition_oras.ps1:929`<br>`scripts/demo_container_acquisition_oras.ps1:930`<br>`scripts/demo_container_acquisition_oras.ps1:970`<br>`scripts/demo_container_acquisition_oras.ps1:1023`<br>`scripts/demo_container_acquisition_oras.ps1:1330`<br>`scripts/demo_container_acquisition_oras.ps1:1331`<br>`scripts/demo_container_acquisition_oras.ps1:1339`<br>`scripts/demo_container_acquisition_oras.ps1:1351`<br>`scripts/demo_container_acquisition_oras.ps1:1365`<br>`scripts/catalog_storage.py:44`<br>`scripts/catalog_storage.py:50`<br>`scripts/demo_container_acquisition_oras.sh:433`<br>`scripts/demo_container_acquisition_oras.sh:494`<br>`scripts/demo_container_acquisition_oras.sh:758`<br>`scripts/demo_container_acquisition_oras.sh:761`<br>`scripts/demo_container_acquisition_oras.sh:762`<br>`scripts/demo_container_acquisition_oras.sh:763`<br>`scripts/demo_container_acquisition_oras.sh:773`<br>`scripts/demo_container_acquisition_oras.sh:775`<br>`scripts/demo_container_acquisition_oras.sh:780`<br>`scripts/demo_container_acquisition_oras.sh:783`<br>`scripts/demo_container_acquisition_oras.sh:785`<br>`scripts/demo_container_acquisition_oras.sh:860`<br>`scripts/demo_container_acquisition_oras.sh:864`<br>`scripts/demo_container_acquisition_oras.sh:865`<br>`scripts/demo_container_acquisition_oras.sh:866`<br>`scripts/demo_container_acquisition_oras.sh:867`<br>`scripts/demo_container_acquisition_oras.sh:888`<br>`scripts/demo_container_acquisition_oras.sh:959`<br>`scripts/demo_container_acquisition_oras.sh:1261`<br>`scripts/demo_container_acquisition_oras.sh:1263`<br>`scripts/demo_container_acquisition_oras.sh:1277`<br>`scripts/demo_container_acquisition_oras.sh:1286`<br>`scripts/demo_container_acquisition_oras.sh:1300`<br>`scripts/demo_software_component_oras.sh:522`<br>`scripts/demo_software_component_oras.sh:793`<br>`scripts/demo_software_component_oras.sh:825`<br>`scripts/demo_software_component_oras.sh:876`<br>`scripts/demo_software_component_oras.sh:1097`<br>`scripts/demo_software_component_oras.sh:1105`<br>`scripts/demo_software_component_oras.sh:1119`<br>`scripts/demo_software_component_oras.sh:1165`<br>`scripts/demo_software_component_oras.ps1:344`<br>`scripts/demo_software_component_oras.ps1:345`<br>`scripts/demo_software_component_oras.ps1:557`<br>`scripts/demo_software_component_oras.ps1:580`<br>`scripts/demo_software_component_oras.ps1:629`<br>`scripts/demo_software_component_oras.ps1:780`<br>`scripts/demo_software_component_oras.ps1:794`<br>`scripts/demo_software_component_oras.ps1:829`<br>`scripts/trusted_container_demo.sh:191`<br>`scripts/trusted_container_demo.sh:195`<br>`scripts/trusted_container_demo.sh:217`<br>`scripts/trusted_container_demo.sh:244`<br>`scripts/trusted_container_demo.sh:252`<br>`scripts/trusted_container_demo.sh:256`<br>`scripts/trusted_container_demo.sh:257`<br>`scripts/trusted_container_demo.sh:361`<br>`scripts/trusted_container_demo.sh:362`<br>`scripts/trusted_container_demo.sh:365`<br>`scripts/trusted_container_demo.sh:423`<br>`scripts/trusted_container_demo.sh:433`<br>`scripts/trusted_container_demo.sh:443`<br>`scripts/trusted_container_demo.sh:454`<br>`piolium/semgrep-rules/custom-security.yaml:41`<br>`client-templates/github-actions-verify-component.yml:66`<br>`client-templates/github-actions-verify-component.yml:182`<br>`client-templates/github-actions-verify-component.yml:359` |
| `SHA-384` | hash | 384 | Quantum-Resistant (Grover's proof) | First-Party Code (SAST/AST)<br>`gatekeeper/app/signer.py:92`<br>`gatekeeper/app/signer.py:317`<br>`gatekeeper/app/signer.py:338`<br>`gatekeeper/app/signer.py:356`<br>`gatekeeper/app/signer.py:357`<br>`gatekeeper/app/storage.py:23`<br>`gatekeeper/app/storage.py:66`<br>`gatekeeper/app/storage.py:76`<br>`gatekeeper/app/storage.py:118`<br>`gatekeeper/app/storage.py:119`<br>`gatekeeper/app/storage.py:120`<br>`gatekeeper/app/crypto_risk.py:21`<br>`gatekeeper/app/crypto_risk.py:28`<br>`gatekeeper/app/crypto_risk.py:63`<br>`gatekeeper/app/remediation.py:32`<br>`gatekeeper/app/bom_generator.py:222`<br>`gatekeeper/app/bom_generator.py:284`<br>`gatekeeper/app/bom_generator.py:920`<br>`gatekeeper/app/bom_generator.py:921`<br>`gatekeeper/app/main.py:1122`<br>`gatekeeper/app/main.py:1869`<br>`gatekeeper/app/main.py:1958`<br>`gatekeeper/app/main.py:2050`<br>`gatekeeper/app/main.py:3572`<br>`gatekeeper/app/main.py:3928`<br>`gatekeeper/app/main.py:4168`<br>`gatekeeper/app/main.py:4302`<br>`gatekeeper/app/main.py:4429`<br>`gatekeeper/app/main.py:4726`<br>`gatekeeper/app/main.py:5271`<br>`gatekeeper/app/scan_report.py:318`<br>`gatekeeper/app/scan_report.py:319`<br>`gatekeeper/app/policy_errors.py:39`<br>`scripts/generate_mtls_keys.sh:12`<br>`scripts/generate_mtls_keys.sh:21`<br>`scripts/generate_mtls_keys.sh:41`<br>`scripts/generate_signing_keys.sh:73`<br>`scripts/demo_container_acquisition_oras.ps1:695`<br>`scripts/demo_container_acquisition_oras.ps1:1248`<br>`scripts/demo_container_acquisition_oras.ps1:1253`<br>`scripts/demo_container_acquisition_oras.ps1:1326`<br>`scripts/demo_container_acquisition_oras.sh:640`<br>`scripts/demo_container_acquisition_oras.sh:1180`<br>`scripts/demo_container_acquisition_oras.sh:1185`<br>`scripts/demo_container_acquisition_oras.sh:1258`<br>`scripts/demo_software_component_oras.sh:1039`<br>`scripts/demo_software_component_oras.sh:1093`<br>`scripts/demo_software_component_oras.ps1:730`<br>`scripts/demo_software_component_oras.ps1:776` |
| `SHA-512` | hash | 512 | Quantum-Resistant (Grover's proof) | First-Party Code (SAST/AST)<br>`gatekeeper/app/signer.py:313`<br>`gatekeeper/app/signer.py:339`<br>`gatekeeper/app/storage.py:22`<br>`gatekeeper/app/storage.py:64`<br>`gatekeeper/app/storage.py:67`<br>`gatekeeper/app/storage.py:75`<br>`gatekeeper/app/storage.py:122`<br>`gatekeeper/app/storage.py:123`<br>`gatekeeper/app/storage.py:143`<br>`gatekeeper/app/crypto_risk.py:22`<br>`gatekeeper/app/crypto_risk.py:29`<br>`gatekeeper/app/crypto_risk.py:64`<br>`gatekeeper/app/remediation.py:33`<br>`gatekeeper/app/remediation.py:251`<br>`gatekeeper/app/bom_generator.py:230`<br>`gatekeeper/app/bom_generator.py:285`<br>`gatekeeper/app/bom_generator.py:922`<br>`gatekeeper/app/bom_generator.py:923`<br>`gatekeeper/app/main.py:130`<br>`gatekeeper/app/main.py:1123`<br>`gatekeeper/app/main.py:1870`<br>`gatekeeper/app/main.py:1959`<br>`gatekeeper/app/main.py:2051`<br>`gatekeeper/app/main.py:2113`<br>`gatekeeper/app/main.py:2498`<br>`gatekeeper/app/main.py:2523`<br>`gatekeeper/app/main.py:3573`<br>`gatekeeper/app/main.py:3929`<br>`gatekeeper/app/main.py:4303`<br>`gatekeeper/app/main.py:4430`<br>`gatekeeper/app/main.py:4492`<br>`gatekeeper/app/main.py:4727`<br>`gatekeeper/app/main.py:5144`<br>`gatekeeper/app/main.py:5272`<br>`gatekeeper/app/scan_report.py:320`<br>`gatekeeper/app/scan_report.py:321`<br>`gatekeeper/app/policy_errors.py:40`<br>`scripts/catalog_storage.py:13` |
| `X.509-Certificate` | certificate | X.509 | Review key length for Grover resistance | First-Party Code (SAST/AST)<br>`gatekeeper/app/crypto_risk.py:357`<br>`gatekeeper/app/crypto_risk.py:425`<br>`gatekeeper/app/bom_generator.py:254` |
| `AES-256-GCM` | block-cipher | 256 | Quantum-Resistant (Grover's proof) | First-Party Code (SAST/AST)<br>`gatekeeper/app/bom_generator.py:189`<br>`gatekeeper/app/bom_generator.py:198`<br>`gatekeeper/app/bom_generator.py:281` |
| `ChaCha20-Poly1305` | stream-cipher | 256 | Quantum-Resistant (Grover's proof) | First-Party Code (SAST/AST)<br>`gatekeeper/app/bom_generator.py:206`<br>`gatekeeper/app/bom_generator.py:282` |
| `HMAC-SHA256` | mac | 256 | Quantum-Resistant (Grover's proof) | First-Party Code (SAST/AST)<br>`gatekeeper/app/bom_generator.py:214`<br>`gatekeeper/app/bus.py:194`<br>`gatekeeper/app/bus.py:204` |
| `HMAC-SHA384` | mac | 384 | Quantum-Resistant (Grover's proof) | First-Party Code (SAST/AST)<br>`gatekeeper/app/bom_generator.py:222` |
| `HMAC-SHA512` | mac | 512 | Quantum-Resistant (Grover's proof) | First-Party Code (SAST/AST)<br>`gatekeeper/app/bom_generator.py:230` |
| `Argon2id` | kdf | 256 | Quantum-Resistant KDF / Password Hashing (Grover-resistant) | First-Party Code (SAST/AST)<br>`gatekeeper/app/bom_generator.py:238` |
| `TLS-1.3` | protocol | v1.3 | TLS 1.3 Transport (Enable hybrid X25519MLKEM768 via OpenSSL 3.5+) | First-Party Code (SAST/AST)<br>`scripts/catalog_frontend.py:24` |
| `httpcore (HTTPS Session TLS 1.2 / 1.3 Client)` | protocol | 256 | Quantum-Resistant (Grover's proof) | Assimilated Upstream CBOM: Python HTTPS/TLS & Cloud SDK Transport Profile<br>`Dependency: httpcore@1.0.7` |
| `httpx (HTTPS Session TLS 1.2 / 1.3 Client)` | protocol | 256 | Quantum-Resistant (Grover's proof) | Assimilated Upstream CBOM: Python HTTPS/TLS & Cloud SDK Transport Profile<br>`Dependency: httpx@0.29.0` |
| `redis (Database SCRAM-SHA-256 / caching_sha2_password Digest & TLS Transport)` | hash | 256 | Quantum-Resistant (Grover's proof) | Assimilated Upstream CBOM: Database Authentication & TLS Protocol Specification<br>`Dependency: redis@8.2.0` |

### ⚠️ Unassimilated Third-Party Binaries & Cryptographic Blind Spots

> ℹ️ *The following third-party dependencies do not have verified upstream CBOM attestations in the catalog. They lower the audit confidence score until explicit CBOMs or attestations are published.* 

| Dependency Name | Version | Package URL (purl) | Status |
|---|---|---|---|
| `dilithium-py` | 1.5.1 | `pkg:pypi/dilithium-py@1.5.1` | 🟡 Unassimilated (No upstream CBOM) |
| `pydantic-settings` | 2.16.4 | `pkg:pypi/pydantic-settings@2.16.4` | 🟡 Unassimilated (No upstream CBOM) |

### ⚛️ Post-Quantum Cryptography (PQC) Modernization Roadmap

NIST finalized the principal post-quantum cryptography standards in August 2024: **FIPS 203** (ML-KEM), **FIPS 204** (ML-DSA), and **FIPS 205** (SLH-DSA). Below is the recommended migration path for replacing quantum-vulnerable public key algorithms and hardening symmetric ciphers against Grover's algorithm.

#### 🗺️ Cryptographic Algorithm Replacement Matrix

| Classical Primitive | Threat Mechanism | Post-Quantum Replacement | NIST Security Level | Migration Guidance |
|---|---|---|---|---|
| **RSA / Diffie-Hellman / ECDH / X25519** (Key Exchange / KEM) | Broken by Shor's algorithm | **ML-KEM-768 / ML-KEM-1024** (FIPS 203) or Hybrid **X25519MLKEM768** | Level 3 (AES-192 equiv) / Level 5 (AES-256 equiv) | Primary general-purpose key encapsulation. For TLS 1.3 and SSH, deploy hybrid `X25519MLKEM768` for seamless interoperability. |
| **RSA-PSS / ECDSA / Ed25519** (Digital Signatures) | Broken by Shor's algorithm | **ML-DSA-65 / ML-DSA-87** (FIPS 204) | Level 3 / Level 5 | Primary general-purpose lattice signatures for PKI, X.509 certs, code signing, and API tokens. |
| **High-Assurance Root / CA Signatures** | Broken by Shor's algorithm | **SLH-DSA** (FIPS 205 / SPHINCS+) | Level 1, 3, 5 | Stateless hash-based signatures with zero lattice assumptions; ideal for long-lived root trust stores. |
| **Firmware / Secure Boot Signing** | Broken by Shor's algorithm | **LMS / XMSS** (RFC 8554 / RFC 8391, NIST SP 800-208) | Level 3 / Level 5 | Stateful hash-based signatures with minimal memory/code overhead; optimal for microcontrollers. |
| **AES-128 (Symmetric Encryption)** | Halved by Grover's (effective 64-bit security) | **AES-256-GCM** or **ChaCha20-Poly1305** | Level 5 (effective 128-bit quantum security) | Upgrade symmetric key lengths from 128-bit to 256-bit to preserve Grover resistance. |
| **SHA-1 / MD5 (Hash Functions)** | Broken classical collisions + quantum Grover | **SHA-256 / SHA-384 / SHA-512 / SHA-3-256** | Level 3 - 5 | Deprecate weak digests immediately. Use SHA-256 or SHA-3-256 as quantum-safe baseline. |

#### 💻 Multi-Language PQC Implementation Recipes

<details>
<summary><b>Swift (iOS, macOS, Server-side Swift)</b></summary>

```swift
import CryptoKit
// 1. Symmetric Grover resistance (use 256-bit keys)
let symmetricKey = SymmetricKey(size: .bits256)
let sealedBox = try AES.GCM.seal(data, using: symmetricKey)

// 2. Post-Quantum KEM via SwiftCrypto / liboqs-swift:
#if canImport(OQS)
import OQS
let kem = OQSKEM(algorithm: .mlkem768)
let (publicKey, secretKey) = try kem.generateKeyPair()
let (ciphertext, sharedSecretSender) = try kem.encapsulate(publicKey: publicKey)
let sharedSecretReceiver = try kem.decapsulate(ciphertext: ciphertext, secretKey: secretKey)
#endif
```
</details>

<details>
<summary><b>Go (Go 1.24+ crypto/mlkem & Hybrid TLS)</b></summary>

```go
package main

import (
    "crypto/mlkem" // Standard library in Go 1.24+
    "crypto/tls"
)

func main() {
    // 1. FIPS 203 ML-KEM-768 Key Encapsulation
    decapsKey, _ := mlkem.GenerateKey768()
    encapsKey := decapsKey.EncapsulationKey()
    ciphertext, sharedSecretClient := encapsKey.Encapsulate()
    sharedSecretServer, _ := decapsKey.Decapsulate(ciphertext)
    _ = sharedSecretServer

    // 2. Hybrid Post-Quantum TLS 1.3 Client
    tlsConfig := &tls.Config{
        MinVersion:       tls.VersionTLS13,
        CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
    }
    _ = tlsConfig
}
```
</details>

<details>
<summary><b>Python (cryptography 44.0+ & liboqs-python)</b></summary>

```python
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# 1. Grover-resistant 256-bit symmetric AEAD
key = AESGCM.generate_key(bit_length=256)
aesgcm = AESGCM(key)

# 2. FIPS 203 ML-KEM-768 via liboqs-python
import oqs
with oqs.KeyEncapsulation('ML-KEM-768') as kem:
    public_key = kem.generate_keypair()
    ciphertext, shared_secret_sender = kem.encap_secret(public_key)
    shared_secret_receiver = kem.decap_secret(ciphertext)
    assert shared_secret_sender == shared_secret_receiver
```
</details>

<details>
<summary><b>Rust (pqcrypto / aws-lc-rs)</b></summary>

```rust
use pqcrypto_kyber::kyber768; // FIPS 203 ML-KEM-768
use pqcrypto_traits::kem::{PublicKey, SecretKey, SharedSecret};

fn main() {
    let (pk, sk) = kyber768::keypair();
    let (ss_sender, ct) = kyber768::encapsulate(&pk);
    let ss_receiver = kyber768::decapsulate(&ct, &sk);
    assert_eq!(ss_sender.as_bytes(), ss_receiver.as_bytes());
}
```
</details>

<details>
<summary><b>Java / Kotlin (Bouncy Castle 1.78+)</b></summary>

```java
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider;
import org.bouncycastle.pqc.jcajce.spec.MLKEMParameterSpec;
import java.security.*;

Security.addProvider(new BouncyCastlePQCProvider());
KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-KEM", "BCPQC");
kpg.initialize(MLKEMParameterSpec.ml_kem_768);
KeyPair kp = kpg.generateKeyPair();
```
</details>

<details>
<summary><b>TypeScript / Node.js</b></summary>

```typescript
import { mlkem768 } from '@noble/post-quantum/ml-kem';

const [aliceKeys, alicePub] = mlkem768.keygen();
const [ciphertext, sharedBob] = mlkem768.encapsulate(alicePub);
const sharedAlice = mlkem768.decapsulate(ciphertext, aliceKeys);
```
</details>

### 🌐 Open Source CBOM Intelligence & Supply Chain Attestation Locators

Third-party dependencies account for the vast majority of cryptographic attack surfaces. When upstream packages do not ship with explicit CBOM files, use the following sources and methods to uncover cryptographic metadata:

1. **OCI 1.1 / Sigstore Cosign Attestations (`application/vnd.cyclonedx+json`)**:
   - Many open-source container images and libraries attach CycloneDX CBOM attestations via Sigstore Cosign.
   - Query attestations using Cosign:
     ```bash
     cosign download attestation --predicate-type https://cyclonedx.org/bom ghcr.io/<org>/<image>:<tag> | jq -r .payload | base64 -d | jq .
     ```
2. **OpenSSF Security Insights (`SECURITY-INSIGHTS.yml`)**:
   - Repositories implementing OpenSSF Security Insights declare encryption standards and key management under `/.github/SECURITY-INSIGHTS.yml`.
3. **Package Registry Provenance & Hash Attestations**:
   - **PyPI (PEP 740)**: Inspect cryptographic provenance via `https://pypi.org/pypi/<package>/json`.
   - **npm Provenance**: Verify build provenance and sign-offs with `npm view <package> --json`.
   - **Swift Package Index**: Discover cryptography framework dependencies directly from SwiftPM manifests and DocC documentation.
4. **Direct Assimilation with `--external-cbom`**:
   - Ingest any vendor or upstream CycloneDX CBOM file directly into `jsi-bom-actions`:
     ```bash
     python scripts/analyze_cbom.py build/cbom.cyclonedx.json --sbom build/sbom.cyclonedx.json --external-cbom vendor.cbom.json
     ```
   - This directly credits verified dependencies and elevates the repository's **Audit Confidence Score**.
