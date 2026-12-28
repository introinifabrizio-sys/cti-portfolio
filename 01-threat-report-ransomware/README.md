# Threat Intelligence Report — WannaCry Ransomware Campaign

**Autore:** Introini Fabrizio
**Data:** 30/12/2026
**Versione:** v1.0

---

## Executive Summary

WannaCry è un malware di tipo ransomware-worm esploso a maggio 2017 che ha criptato i file su oltre 200.000–230.000 computer Windows in più di 150 paesi, chiedendo un riscatto in bitcoin. Il malware si è diffuso sfruttando una vulnerabilità non patchata del protocollo SMB - EternalBlue/MS17-010. L'impatto è stato considerevole in tutto il mondo, dove tra gli enti più importanti che sono stati colpiti figurano la National Health Service e la Deutsche Bahn tedesca. Il malware è stato fermato in maniera accidentale grazie alla scoperta di un kill switch che ha fermato la diffusione malevola. Questo report analizza la campagna secondo il Diamond Model, mappa le tecniche usate secondo il framework MITRE ATT&CK e fornisce raccomandazioni di mitigazione.

---

## Diamond Model

**Adversary:** L'attacco è stato attribuito con alta confidenza dalla community di threat intelligence al gruppo Lazarus Group, legato alla Corea del Nord e presumibilmente sponsorizzato dall'intelligence militare di Pyongyang. Si tratta tuttavia di un'attribuzione ampiamente diffusa ma non confermata con certezza assoluta.

**Capability:** Ransomware WannaCry, veicolato tramite l'exploit EternalBlue (MS17-010) e la backdoor DoublePulsar, entrambi trapelati dal leak del gruppo Shadow Brokers.

**Infrastructure:** Dominio kill-switch (registrato per disattivare la propagazione), wallet Bitcoin per la raccolta dei riscatti, host infetti utilizzati per la propagazione worm-like via SMB.

**Victim:** Organizzazioni con sistemi Windows e protocollo SMBv1 non patchato, colpite indiscriminatamente a livello globale (es. NHS, Deutsche Bahn).

---

## Technical Analysis

Il malware in questione, WannaCry, è stato una novità pericolosa per quanto riguarda il mondo dei virus, perché la vittima lo contraeva semplicemente avendo una macchina Windows non aggiornata, e quindi senza bisogno di un vettore di contagio: questo l'ha reso pericolosamente silenzioso e innovativo.

Prima di avviare ogni attività, l'eseguibile `mssecsvc.exe` eseguiva un controllo di connettività HTTP tramite la funzione Windows `InternetOpenUrlA` verso un dominio hardcoded: `http://iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com`. Se la richiesta — volutamente studiata per non ottenere risposta — falliva, il virus infettava la macchina. Nei bollettini tecnici come l'allerta CISA TA17-132A, le agenzie governative hanno indicato le query DNS verso questo dominio (e verso altri domini kill-switch individuati nelle varianti successive) come Indicatore di Compromissione (IoC) primario per individuare macchine già infette all'interno delle reti aziendali.

Una volta superato il controllo del kill-switch, il componente worm avviava due thread paralleli per cercare nuovi bersagli sulla porta TCP 445 (utilizzata dal servizio di condivisione file Windows SMBv1):

1. **Scansione LAN (rete locale):** generava un elenco di tutti gli indirizzi IP nella stessa sottorete locale dell'host infetto, tentando connessioni simultanee sulla porta 445.
2. **Scansione WAN (Internet pubblico):** generava indirizzi IPv4 casuali a livello globale (escludendo indirizzi riservati o locali come 127.x.x.x e 10.x.x.x), tentando connessioni esterne su larga scala per infettare qualsiasi server esposto direttamente su Internet.

Individuato un host con la porta 445 aperta, WannaCry sfruttava la vulnerabilità **CVE-2017-0144** (parte del pacchetto di vulnerabilità risolto da Microsoft nel bollettino MS17-010 di marzo 2017) tramite l'exploit **EternalBlue**. EternalBlue sfruttava un errore di gestione della memoria (buffer overflow) nel protocollo SMBv1 inviando pacchetti appositamente predisposti, permettendo di eseguire codice arbitrario direttamente a livello di kernel senza alcuna autenticazione né interazione da parte dell'utente.

Successivamente, attraverso la falla aperta da EternalBlue, il malware installava in memoria kernel una versione modificata della backdoor **DoublePulsar**. Prima di iniettare il payload, lo shellcode inviava un comando "ping" SMB per verificare se DoublePulsar fosse già presente sulla macchina target. Se presente, sfruttava direttamente la backdoor per caricare la DLL malevola (`mssecsvc2.0`); in caso contrario, la installava in memoria per garantire l'esecuzione del ransomware con privilegi massimi.

A differenza di altri malware che scaricano il carico utile da server remoti (Command & Control), WannaCry conteneva il ransomware vero e proprio incorporato nelle proprie risorse interne (un archivio ZIP protetto da password `WNcry@2ol7`). Una volta ottenuto il controllo del sistema tramite DoublePulsar, l'eseguibile estraeva sul disco il componente cifrante (`tasksche.exe`), i file di lingua per la schermata di riscatto e l'interfaccia grafica (`@WanaDecryptor@.exe`), avviando il processo di cifratura:

3. **Algoritmi crittografici:** utilizzava una combinazione di crittografia simmetrica (AES-128 in modalità CBC) per cifrare rapidamente ogni singolo file e crittografia asimmetrica (RSA-2048) per proteggere la chiave AES univoca generata per ciascun file.
4. **Inibizione del ripristino:** eseguiva comandi di sistema (`vssadmin delete shadows /all /quiet`, `wbadmin`, `bcdedit`) per eliminare le copie shadow di Windows e disabilitare il ripristino di emergenza.
5. **Estensione e riscatto:** rinominava i file colpiti (oltre 170 estensioni tra documenti, database, immagini e archivi) aggiungendo il suffisso `.WNCRY`, rilasciando l'avviso con richiesta di pagamento iniziale di 300 dollari in Bitcoin (raddoppiata a 600 dollari dopo 3 giorni, con minaccia di cancellazione definitiva dopo 7 giorni).

Subito dopo l'esecuzione sulla nuova macchina infetta, l'intero ciclo ripartiva in autonomia: il nuovo host avviava a sua volta i thread di scansione sulla porta 445 sia verso la rete locale sia verso indirizzi IP pubblici casuali. Questa architettura ibrida (worm + ransomware) è il motivo per cui una singola macchina non aggiornata all'interno di una rete aziendale o ospedaliera bastava a compromettere l'intera infrastruttura in pochi minuti.

---

## Indicatori di Compromissione (IOC)

| File | MD5 | SHA256 |
|---|---|---|
| `mssecsvc.exe` | `db349b97c37d22f5ea1d1841e3c89eb4` | `24d004a104d4d54034dbcffc2a4b19a11f39008a575aaa614ea04703480b1022c` |
| `tasksche.exe` | `84c82835a5d21bbcf75a61706d8ab549` | `ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa` |
| `@WanaDecryptor@.exe` | `7bf2b57f2a205768755c07f238fb32cc` | `b9c5d4339809e0ad9a00d4d3dd26fdf44a32819a54abf846bb9b560d81391c25` |
| DLL cifratura interna | `f351e1fcca0c4ea05fc44d15a17f8b36` | `4a468603fdcb7a2eb5770705898cf9ef37aade532a7964642ecd705a74794b79` |

**Dominio kill-switch:** `http://iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com`

**Wallet Bitcoin:**
- `115p7UMMngoj1pMvkpHijcRdfJNXj6LrLn`
- `12t9YDPgwueZ9NyMgw519p7AA8isjr6SMw`
- `13AM4VW2dhxYgXeQepoHkHSQuy6NgaEb94`

**Estensione file cifrati:** `.WNCRY`

![IOC - Hash](screenshots/misp-ioc-hashes.png)
![IOC - Rete e dominio kill-switch](screenshots/misp-ioc-network.png)
![IOC - Wallet Bitcoin](screenshots/misp-ioc-wallets.png)

---

## MITRE ATT&CK Mapping

Le tecniche adoperate dalla campagna WannaCry sono state mappate secondo il framework MITRE ATT&CK, utilizzando la piattaforma MISP per la gestione strutturata dell'evento e dei relativi tag Galaxy:

| Tecnica | Nome | Tattica |
|---|---|---|
| T1210 | Exploitation of Remote Services | Lateral Movement |
| T1021.002 | Remote Services: SMB/Windows Admin Shares | Lateral Movement |
| T1486 | Data Encrypted for Impact | Impact |
| T1489 | Service Stop | Impact |

![MITRE ATT&CK Mapping in MISP](screenshots/misp-attck-mapping.png)

---

## Vulnerability Prioritization

Dal punto di vista della gestione delle vulnerabilità, la falla sfruttata da WannaCry (CVE-2017-0144, alla base dell'exploit EternalBlue) rappresentava un caso da priorità massima secondo i criteri tipici di un tool di Vulnerability Management come Qualys VMDR.

In primo luogo, il punteggio CVSS della vulnerabilità era elevato (9.3, categoria critica), riflettendo un vettore di attacco di rete, una complessità di sfruttamento bassa e l'assenza di qualsiasi autenticazione richiesta. In secondo luogo, a differenza di molte vulnerabilità "teoriche", EternalBlue era un exploit già pubblicamente disponibile e armato, trapelato dal leak del gruppo Shadow Brokers prima ancora dell'attacco WannaCry — un fattore che in Qualys VMDR aumenta automaticamente il livello di urgenza, perché il rischio di sfruttamento reale non è ipotetico ma concreto e immediato.

Inoltre, i sistemi affetti (Windows con SMBv1 attivo) sono tipicamente asset centrali nelle reti aziendali — server file, workstation condivise, infrastrutture ospedaliere, come dimostrato dal caso NHS — rendendo l'impatto potenziale di un compromesso particolarmente elevato.

Microsoft aveva rilasciato la patch correttiva (bollettino MS17-010) a marzo 2017, circa due mesi prima della diffusione di WannaCry a maggio. Un processo di patch management maturo, supportato da un tool di vulnerability management con prioritizzazione basata su rischio reale (CVSS + exploit disponibile + criticità asset), avrebbe dovuto identificare questa vulnerabilità come priorità assoluta e applicare la patch entro pochi giorni dal rilascio — rendendo l'attacco, con alta probabilità, evitabile.

---

## Mitigazioni e Raccomandazioni

Sulla base dell'analisi condotta, si raccomandano le seguenti contromisure per prevenire o limitare l'impatto di campagne simili a WannaCry:

- **Patch management tempestivo:** l'applicazione rapida delle patch di sicurezza critiche, in particolare quelle relative a vulnerabilità con exploit pubblicamente disponibile, rimane la contromisura più efficace. La patch MS17-010 era disponibile da due mesi prima dell'attacco.
- **Disabilitazione di SMBv1:** il protocollo, ormai obsoleto e vulnerabile, dovrebbe essere disabilitato su tutti i sistemi dove non strettamente necessario per compatibilità legacy.
- **Segmentazione di rete:** suddividere la rete in segmenti isolati limita la capacità di propagazione worm-like di malware come WannaCry, contenendo l'impatto a un singolo segmento anche in caso di compromissione iniziale.
- **Backup offline e immutabili:** mantenere backup non raggiungibili dalla rete principale garantisce la possibilità di ripristino dei dati senza necessità di pagare il riscatto, neutralizzando l'eliminazione delle shadow copies operata dal malware.
- **Endpoint Detection & Response (EDR):** strumenti di rilevamento comportamentale permettono di identificare attività anomale (come la cifratura di massa di file) in tempo reale, consentendo un intervento prima del completamento dell'attacco.
- **Monitoraggio basato su Indicatori di Compromissione (IOC):** l'integrazione di feed di threat intelligence, come la piattaforma MISP utilizzata in questa analisi, permette il rilevamento tempestivo di infrastrutture e artefatti noti associati a campagne malevole.

---

## Conclusioni

L'analisi della campagna WannaCry dimostra come una singola vulnerabilità non patchata, combinata con un meccanismo di propagazione worm-like, possa generare un impatto su scala globale in tempi estremamente ridotti. L'applicazione del Diamond Model ha permesso di scomporre l'attacco nei suoi elementi fondamentali, evidenziando il collegamento tra un adversary sofisticato, una capability tecnicamente avanzata (EternalBlue e DoublePulsar) e un'infrastruttura progettata per massimizzare sia la diffusione che la monetizzazione tramite riscatto.

Il mapping secondo il framework MITRE ATT&CK ha inoltre mostrato come le tecniche utilizzate (sfruttamento di servizi remoti, movimento laterale via SMB, cifratura dei dati e interruzione dei servizi) rientrino in pattern comportamentali ben noti e documentati, utili per il riconoscimento e la prevenzione di attacchi futuri con caratteristiche simili.

L'analisi di prioritizzazione della vulnerabilità conferma infine un principio centrale della cyber security difensiva: la disponibilità di una patch non equivale a protezione, se non accompagnata da processi di patch management efficaci e da strumenti di vulnerability management capaci di tradurre il rischio tecnico in priorità operative concrete.

Il caso WannaCry resta, a distanza di anni, un riferimento imprescindibile per comprendere l'importanza di un approccio difensivo che integri threat intelligence, gestione delle vulnerabilità e capacità di rilevamento comportamentale.
