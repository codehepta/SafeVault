# net10 skill ağacı

.NET 10 (LTS) ağırlıklı çalışan ekipler için, kodlama ajanlarına (Claude Code, Codex, GitHub Copilot,
Cursor, Gemini CLI) **.NET 10'u doğru yazdıran** bir skill ağacı. Üç katmandan oluşur:

1. **Kendi bilgi skill'lerimiz (4 adet)**: `net10-guardrails`, `csharp-14`, `aspnetcore-10`, `efcore-10`.
   Her biri olgular, kurallar, gotcha'lar ve guard'lardan (".NET 10'da OLMAYANLAR") oluşur; içindeki her kod
   örneği net10.0'da derlenir, iddiaların bir kısmı çalışma zamanında test edilir.
2. **Microsoft'un resmî skill'leri** (`dotnet/skills`, 52 adet): test, MSBuild, tanılama, yükseltme, EF optimizasyonu...
   Değiştirilmeden, sabit bir commit'ten kopyalanır.
3. **Topluluk skill'leri** (Aaronontheweb, managedcode, github/awesome-copilot, microsoft/skills): yalnızca
   Microsoft'un kapsamadığı boşlukları dolduranlar (Testcontainers, OpenTelemetry, Aspire, Microsoft Learn araması...).

Toplam **69 skill, 10 dal** (8 varsayılan + 2 isteğe bağlı). Tek bir git deposu; her makinede aynı içerik.

---

## Neden böyle? (Makaleden çıkarılanlar)

Kaynak: Anton Martyniuk, *"I taught Claude .NET 11"* (antondevtips.com, Kasım 2026). Makalenin ana fikirleri:

- **Bilgi skill'i ≠ iş akışı skill'i.** Bilgi skill'i modelin eksik olduğu olguları öğretir. İyi bir bilgi skill'i
  4 parçadır: *olgular* (hangi API var), *kurallar* (nasıl/ne zaman), *gotcha'lar* (modelin bilse bile yaptığı hatalar),
  *guard'lar* (henüz OLMAYAN şeyler — model uydurmasın diye).
- **Her örnek derlenmeli.** Makalede resmî EF Core 11 dokümanındaki bir örnek bile derlenmiyordu.
- **`DO NOT USE FOR` ile kapsamı sınırla**: .NET 11 skill'i .NET 10 projesinde sessiz kalmalı.
- **Microsoft'un kapsadığını tekrar yazma**, ona yönlendir (`dotnet/skills` marketplace).
- **Önce/sonra ölç.** Model yeni sürümü öğrendiğinde testi tekrarla; fark yoksa skill'i sil.

**.NET 10 için durum farklı:** Güncel modeller .NET 10 GA'yı biliyor. Bizim ölçümümüzde (aşağıda) Opus 5.5 skill'siz de
4 görevin 4'ünü doğru yaptı; hatalar daha küçük modellerde ve iki yönde çıktı:
**(a)** .NET 11/C# 15'in .NET 10 projesine sızması, **(b)** .NET 6-9 alışkanlıkları (eski `GroupJoin` sol join,
elle YAML endpoint'i, enum'la "exhaustive" switch). Bu yüzden bu ağaç büyük bilgi dökümleri yerine:
ince .NET 10 bilgi skill'leri + *.NET 10'da gerçekten derlenmeyen* guard testleri + Microsoft'un iş akışı skill'leri.

---

## Ağaç

```
net10-skills/
├── .claude-plugin/marketplace.json      Claude Code marketplace  ("net10-skills")
├── .github/plugin/marketplace.json      GitHub Copilot CLI / VS Code
├── .cursor-plugin/marketplace.json      Cursor
├── .agents/plugins/marketplace.json     OpenAI Codex
├── tree.json                            TEK DOĞRULUK KAYNAĞI: dallar, skill'ler, kaynaklar, commit'ler
├── skills.index                         install betikleri için düz liste (sync.py üretir)
├── plugins/
│   ├── net10-core/     11  net10-guardrails*, csharp-14*, csharp-refactoring, csharp-scripts, dotnet-breaking-changes,
│   │                       setup-local-sdk, microsoft-extensions, serialization, csharp-concurrency-patterns,
│   │                       microsoft-docs, microsoft-code-reference   (+ C# LSP, + Microsoft Learn MCP)
│   ├── net10-web/       3  aspnetcore-10*, dotnet-webapi, aspire
│   ├── net10-data/      4  efcore-10*, optimizing-ef-core-queries, create-datadriven-aspnetcore, efcore-patterns
│   ├── net10-testing/  20  run-tests, filter-syntax, platform-detection, code-testing, writing-mstest-tests,
│   │                       test-anti-patterns, assertion-quality, coverage-analysis, testcontainers-integration-tests, ...
│   ├── net10-build/     4  msbuild, directory-build-organization, convert-to-cpm, sdk-container-publishing
│   ├── net10-diag/      6  analyzing-dotnet-performance, dotnet-trace-collect, dump-collect, microbenchmarking, ...
│   ├── net10-upgrade/   8  migrate-dotnet8-to-dotnet9, migrate-dotnet9-to-dotnet10, migrate-dotnet10-to-dotnet11, ...
│   ├── net10-ai/        2  technology-selection, dotnet-mcp-builder
│   ├── net10-blazor/    9  (isteğe bağlı) Microsoft Blazor paketi
│   └── net10-next/      2  (isteğe bağlı) process-api-net11, system-text-json-net11 — sadece net11.0'a geçen projeler
├── scripts/            sync.py, validate.py, install.sh, install.ps1, verify-examples.sh
├── tests/guards/       .NET 11 kodu: net10.0'da belirtilen hata koduyla DERLENMEMELİ (12 dosya)
├── tests/runtime/      EF Core 10 (SQLite) ve ASP.NET Core 10 (TestServer) çalışma zamanı kontrolleri
├── tests/scenarios/    önce/sonra görevleri, başlangıç projesi, sonuçlar
└── templates/          .claude/settings.json ve AGENTS.md/CLAUDE.md parçaları
```
`*` = bu ağacın kendi skill'i. Tam liste ve hangi skill'in neden seçildiği: `tree.json` (`why` alanı),
dışarıda bırakılan 114 skill ve gerekçesi: `tree.json` → `excluded`.

---

## Kurulum (birden çok makine)

Önce ağacı tek bir yerde tutun. Şu an `codehepta/SafeVault` deposunun `net10-skills/` klasöründe;
**önerilen**, kendi deposuna taşımak (aşağıda "Kendi deposuna taşıma"). Komutlarda iki seçeneği de gösteriyorum.

### Yol A — Claude Code eklenti marketplace'i (önerilen)

**A1. Klon + yerel marketplace** (bu ortamda uçtan uca test edildi). Her makinede bir kez:

```bash
git clone https://github.com/codehepta/SafeVault.git ~/src/SafeVault
claude plugin marketplace add ~/src/SafeVault/net10-skills
for p in core web data testing build diag upgrade; do claude plugin install net10-$p@net10-skills; done
claude plugin list
```

Eklentiler klasörden yerinde yüklenir: güncelleme için `git -C ~/src/SafeVault pull` yeterli (sonraki oturumda
ya da `/reload-plugins` ile devreye girer).

**A2. Ayarlarla otomatik kayıt** (klon gerekmez). `~/.claude/settings.json` içine (şablon: `templates/claude-settings.user.json`).
Claude Code, ayarlarda bildirilen ama makinede olmayan marketplace'i **oturum başladıktan sonra arka planda** klonlar ve
etkin eklentileri indirir (`claude plugin ...` alt komutları bunu tetiklemez; bir oturum açın):

```json
{
  "extraKnownMarketplaces": {
    "net10-skills": {
      "source": {
        "source": "github",
        "repo": "codehepta/SafeVault",
        "path": "net10-skills/.claude-plugin/marketplace.json",
        "sparsePaths": ["net10-skills"]
      }
    }
  },
  "enabledPlugins": {
    "net10-core@net10-skills": true,
    "net10-web@net10-skills": true,
    "net10-data@net10-skills": true,
    "net10-testing@net10-skills": true,
    "net10-build@net10-skills": true,
    "net10-diag@net10-skills": true,
    "net10-upgrade@net10-skills": true
  }
}
```

- Marketplace bir alt klasörde olduğu için `claude plugin marketplace add` yerine `path` alanlı bu ayar gerekir.
  Dal birleştirilene kadar `"ref": "claude/dreamy-galileo-mbrqur"` ekleyin.
- Ağaç kendi deposuna taşındıysa tek komut yeter: `claude plugin marketplace add codehepta/net10-skills`
  ve `claude plugin install net10-core@net10-skills` (diğer dallar için tekrarlayın).
- GitHub SSH anahtarı olmayan makinelerde: `export CLAUDE_CODE_PLUGIN_PREFER_HTTPS=1`.
- **Ekip/proje bazında**: aynı JSON'u bir .NET deposunun `.claude/settings.json` dosyasına koyup commit'leyin
  (`templates/claude-settings.project.json`). Klasöre güvenen her ekip üyesine eklentiler otomatik önerilir.
- Güncelleme: `claude plugin marketplace update net10-skills` (veya `/plugin` menüsünden otomatik güncellemeyi açın).

`net10-core` eklentisi ayrıca Microsoft'un **C# dil sunucusunu (LSP)** ve **Microsoft Learn MCP** sunucusunu getirir.

### Yol B — Her ajan için betik (Claude Code, Codex, Copilot CLI, Cursor, Gemini)

```bash
git clone https://github.com/codehepta/SafeVault.git ~/src/SafeVault        # ya da ayrı net10-skills deposu
cd ~/src/SafeVault/net10-skills

bash scripts/install.sh                                   # Claude Code, varsayılan 8 dal, symlink
bash scripts/install.sh --agent all                       # + ~/.agents (Codex/Copilot/Gemini) + ~/.copilot + ~/.cursor
bash scripts/install.sh --domain core,web,data            # sadece bazı dallar
bash scripts/install.sh --domain blazor                   # isteğe bağlı dal
bash scripts/install.sh --only local                      # sadece bizim 4 .NET 10 skill'i (Microsoft eklentilerini ayrıca kuranlar için)
bash scripts/install.sh --list                            # ağacı yazdır
bash scripts/install.sh --uninstall --agent all           # sadece bu betiğin kurduklarını kaldırır
```

Windows (PowerShell 5.1/7; yönetici izni gerekmez, junction kullanır):

```powershell
pwsh scripts/install.ps1 -Agent all -Domain core,web,data
pwsh scripts/install.ps1 -Uninstall
```

- Symlink/junction modunda güncelleme sadece `git pull`'dur.
- Betik, sizin kendi oluşturduğunuz aynı isimli bir skill klasörünün üzerine yazmaz (`--force` hariç).

### Yol C — Bir depoya gömme (ekip `git pull` ile alır)

```bash
bash scripts/install.sh --project ~/src/MyApi --agent claude,copilot,agents
# -> MyApi/.claude/skills, MyApi/.github/skills, MyApi/.agents/skills (kopya; commit'leyin)
```

### Her .NET deposuna ekleyin (en ucuz guard)

- `templates/AGENTS.snippet.md` içeriğini deponun `CLAUDE.md` / `AGENTS.md` / `.github/copilot-instructions.md`
  dosyasına yapıştırın.
- SDK'yı sabitleyin; aksi halde .NET 11 SDK'sı kurulu makine projeyi farklı derler (`LangVersion=latest` C# 15 olur):
  ```json
  { "sdk": { "version": "10.0.100", "rollForward": "latestFeature" } }
  ```

### Bağlam maliyeti

Her skill'in açıklaması her oturumun bağlamına girer. Claude Code'un ölçtüğü sürekli maliyet:

| Dal | Skill | Sürekli (token) |
|---|---|---|
| net10-core | 11 | ~2.300 |
| net10-web | 3 | ~900 |
| net10-data | 4 | ~900 |
| net10-testing | 20 | ~4.500 |
| net10-build | 4 | ~1.100 |
| net10-diag | 6 | ~900 |
| net10-upgrade | 8 | ~2.700 |
| net10-ai | 2 | ~750 |
| net10-blazor (opsiyonel) | 9 | ~2.000 |
| net10-next (opsiyonel) | 2 | ~650 |

Varsayılan 8 dal ≈ 14.000 token. Projede ihtiyaç olmayan dalları kapatın (ör. yükseltme bittiyse `net10-upgrade`).

---

## Ölçüm: önce / sonra

Makaledeki yöntemin aynısı: aynı başlangıç projesi (`tests/scenarios/starter`, ASP.NET Core 10 + EF Core 10 + SQLite),
görev başına temiz kopya, web araması kapalı, sonuç net10.0'da derlendi ve incelendi. Görevler: `tests/scenarios/tasks.md`.
"Skill ile" koşularında sadece bu ağacın 4 kendi skill'i projede kuruluydu. Her görev bir kez koşturuldu: bu bir örneklemdir, kıyaslama değildir.

Ayrıntılı tablo: [tests/scenarios/results.md](tests/scenarios/results.md).

---

## Bakım

```bash
python3 scripts/validate.py            # frontmatter, isim tekilliği, tree.json <-> disk tutarlılığı
python3 scripts/sync.py --check        # kopyalanan skill'ler sabit commit ile birebir aynı mı (CI)
bash scripts/verify-examples.sh        # örnekler derleniyor mu, guard'lar başarısız mı, runtime kontrolleri geçiyor mu
python3 scripts/sync.py --bump         # tüm kaynakları son commit'e taşı, yeniden kopyala, sürümü artır,
                                       # tree.json'da olmayan yeni upstream skill'leri listele
```

- Yeni skill eklemek / çıkarmak: `tree.json`'u düzenleyin → `python3 scripts/sync.py` → `validate.py`.
- Kendi skill'lerimizi düzenlerken: önce bir baseline (skill'siz) test, sonra skill'li test (`tests/scenarios`).
- Model .NET 10'u tamamen öğrendiğinde (skill'siz koşu aynı kodu yazıyorsa) ilgili bilgi skill'ini silin.
- Ekip .NET 11'e geçtiğinde: `net10-next` dalını açın, `migrate-dotnet10-to-dotnet11` ile yükseltin; makalenin
  .NET 11 skill'leri (`csharp-15-unions`, `csharp-15-features`, `aspnetcore-11`, `efcore-11`) makalenin sonundan indirilebilir.

### Kendi deposuna taşıma (önerilen)

```bash
cd ~/src/SafeVault
git subtree split --prefix=net10-skills -b net10-skills-only
# GitHub'da boş codehepta/net10-skills deposunu oluşturun, sonra:
git push https://github.com/codehepta/net10-skills.git net10-skills-only:main
```
Sonra her makinede: `claude plugin marketplace add codehepta/net10-skills`. Copilot CLI (`/plugin marketplace add`),
VS Code (`chat.plugins.marketplaces`), Cursor ve Codex (`codex plugin marketplace add`) manifestleri de hazır;
`.github/workflows/verify.yml` o depoda CI olarak çalışır.

---

## Bilinen sınırlamalar ve upstream uyarıları

- `create-datadriven-aspnetcore` (Microsoft) `.WithOpenApi()` öneriyor; .NET 10'da bu ASPDEPR002 uyarısı verir.
  `aspnetcore-10` doğru alternatifi söylüyor.
- `testcontainers-integration-tests` örnekleri xUnit v2 yaşam döngüsünü kullanıyor (xUnit v3'te `ValueTask`);
  `snapshot-testing` `Verify.Xunit` diyor (xUnit v3 için `Verify.XunitV3`); `efcore-patterns` testlerde InMemory
  sağlayıcıyı öneriyor (SQLite in-memory veya Testcontainers tercih edin).
- `code-testing` geniş istekleri `test-engineer` ajanına devrediyor; o ajan bu ağaçta yok, iş satır içinde yapılır.
- C# LSP ve Microsoft Learn MCP yalnızca eklenti (Yol A) kurulumunda gelir; betikle kurulumda MCP'yi kendiniz
  ekleyin: `claude mcp add --transport http microsoft-learn https://learn.microsoft.com/api/mcp`.
- Microsoft'un `csharp-expert` skill'i bilerek dışarıda: kullanıcıya Microsoft marketplace eklentilerini kurdurmaya
  çalışan bir yönlendirici; bu ağaçla çakışır.
- `install.ps1` PowerShell 7.6 ile Linux'ta test edildi (symlink yolu); Windows junction yolu gerçek Windows'ta denenmedi.
- Kaynak notu: Microsoft dokümanlarının bazı .NET 10 iddiaları derleyiciyle çelişti (ör. `MLDsa` deneysel uyarısı,
  `dnx --yes`); referans dosyalarında derleyicinin sonucu esas alındı.

## Kaynaklar

- Makale: https://antondevtips.com/blog/i-taught-claude-dotnet-11
- Microsoft .NET Agent Skills: https://github.com/dotnet/skills
- Microsoft Learn: What's new in .NET 10 / C# 14 / ASP.NET Core 10 / EF Core 10 ve .NET 10 breaking changes
- Agent Skills standardı: https://agentskills.io
- Topluluk: https://github.com/Aaronontheweb/dotnet-skills, https://github.com/managedcode/dotnet-skills,
  https://github.com/github/awesome-copilot, https://github.com/microsoft/skills
- Lisanslar: `LICENSE` (bu ağacın kendi dosyaları, MIT), `THIRD_PARTY_NOTICES.md` ve `licenses/` (upstream, hepsi MIT)
