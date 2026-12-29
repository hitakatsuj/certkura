import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  UNKNOWN_ISSUER_DISPLAY_NAME,
  UNKNOWN_ISSUER_GROUP_KEY,
  compareTargetRows,
  computeSnapshotDiff,
  filterTargetEntries,
  groupTargetRowsByIssuer,
  nextSortState,
  normalizeIssuerKeyPart,
  resolvePrimaryIssuerGroup,
  sortTargetRows,
  type TargetListRow,
} from "../src/utils/listView.ts";
import type { CertSnapshot, TargetEntry, TargetKind } from "../src/types/models.ts";
import type { ListPrimaryStatusTone, TargetListDisplay } from "../src/utils/ctDisplay.ts";

function makeDisplay(overrides: Partial<TargetListDisplay> = {}): TargetListDisplay {
  return {
    primaryStatusTone: "ok",
    primaryStatusLabel: "正常",
    summaryBucket: "ok",
    isCtPrimary: false,
    daysRemaining: 60,
    notAfter: "2027-03-01T00:00:00Z",
    earlyExpiryWarning: false,
    earliestValidNotAfter: undefined,
    ctBadge: { kind: "not_applicable" },
    ...overrides,
  };
}

function makeEntry(overrides: Partial<TargetEntry> = {}): TargetEntry {
  return {
    id: "t-1",
    fqdn: "example.com",
    port: 443,
    kind: "standard",
    ctOptIn: false,
    memo: "",
    ...overrides,
  };
}

function makeRow(
  entryOverrides: Partial<TargetEntry>,
  displayOverrides: Partial<TargetListDisplay> = {}
): TargetListRow {
  return {
    entry: makeEntry(entryOverrides),
    display: makeDisplay(displayOverrides),
  };
}

describe("ソート（残り日数・有効期限・状態・種別・FQDN・タイブレーク）", () => {
  it("残り日数なし行は昇順・降順のどちらでも常に末尾に寄る", () => {
    const rows: TargetListRow[] = [
      makeRow({ id: "t-none-b", fqdn: "b.example.com" }, { daysRemaining: undefined }),
      makeRow({ id: "t-30", fqdn: "c.example.com" }, { daysRemaining: 30 }),
      makeRow({ id: "t-expired", fqdn: "d.example.com" }, { daysRemaining: -5 }),
      makeRow({ id: "t-none-a", fqdn: "a.example.com" }, { daysRemaining: undefined }),
      makeRow({ id: "t-5", fqdn: "e.example.com" }, { daysRemaining: 5 }),
    ];

    const asc = sortTargetRows(rows, "days_remaining", "asc").map((r) => r.entry.id);
    assert.deepEqual(asc, ["t-expired", "t-5", "t-30", "t-none-a", "t-none-b"]);

    const desc = sortTargetRows(rows, "days_remaining", "desc").map((r) => r.entry.id);
    assert.deepEqual(desc, ["t-30", "t-5", "t-expired", "t-none-a", "t-none-b"]);
  });

  it("有効期限なし行（undefined・不正日付）は昇順・降順とも常に末尾に寄る", () => {
    const rows: TargetListRow[] = [
      makeRow({ id: "t-none", fqdn: "z.example.com" }, { notAfter: undefined }),
      makeRow({ id: "t-late", fqdn: "b.example.com" }, { notAfter: "2027-06-01T00:00:00Z" }),
      makeRow({ id: "t-invalid", fqdn: "a.example.com" }, { notAfter: "not-a-date" }),
      makeRow({ id: "t-early", fqdn: "c.example.com" }, { notAfter: "2027-01-10T00:00:00Z" }),
    ];

    const asc = sortTargetRows(rows, "not_after", "asc").map((r) => r.entry.id);
    assert.deepEqual(asc, ["t-early", "t-late", "t-invalid", "t-none"]);

    const desc = sortTargetRows(rows, "not_after", "desc").map((r) => r.entry.id);
    assert.deepEqual(desc, ["t-late", "t-early", "t-invalid", "t-none"]);
  });

  it("状態列は深刻度順（期限切れ→重大→警告→エラー系→直接取得不可→CT不明→未チェック→正常）で昇順・降順が反転する", () => {
    const tones: ListPrimaryStatusTone[] = [
      "ok",
      "unchecked",
      "neutral_ct",
      "direct_unreachable",
      "error",
      "warning",
      "critical",
      "expired",
    ];
    const rows = tones.map((tone, idx) =>
      makeRow(
        { id: `t-${idx}`, fqdn: `host-${idx}.example.com` },
        { primaryStatusTone: tone }
      )
    );

    const ascTones = sortTargetRows(rows, "status", "asc").map(
      (r) => r.display.primaryStatusTone
    );
    assert.deepEqual(ascTones, [
      "expired",
      "critical",
      "warning",
      "error",
      "direct_unreachable",
      "neutral_ct",
      "unchecked",
      "ok",
    ]);

    const descTones = sortTargetRows(rows, "status", "desc").map(
      (r) => r.display.primaryStatusTone
    );
    assert.deepEqual(descTones, [
      "ok",
      "unchecked",
      "neutral_ct",
      "direct_unreachable",
      "error",
      "warning",
      "critical",
      "expired",
    ]);
  });

  it("種別列は固定順（通常→Cloudflare配下→内部）で昇順・降順が反転する", () => {
    const kinds: TargetKind[] = ["internal", "standard", "cloudflare"];
    const rows = kinds.map((kind, idx) =>
      makeRow({ id: `t-${idx}`, fqdn: `host-${idx}.example.com`, kind })
    );

    assert.deepEqual(
      sortTargetRows(rows, "kind", "asc").map((r) => r.entry.kind),
      ["standard", "cloudflare", "internal"]
    );
    assert.deepEqual(
      sortTargetRows(rows, "kind", "desc").map((r) => r.entry.kind),
      ["internal", "cloudflare", "standard"]
    );
  });

  it("同値タイブレークは常に FQDN 昇順 → ポート昇順 → 登録順（id）で安定化する", () => {
    const rows: TargetListRow[] = [
      makeRow({ id: "t-2", fqdn: "beta.example.com", port: 443 }, { daysRemaining: 10 }),
      makeRow({ id: "t-4", fqdn: "alpha.example.com", port: 8443 }, { daysRemaining: 10 }),
      makeRow({ id: "t-3", fqdn: "alpha.example.com", port: 443 }, { daysRemaining: 10 }),
      makeRow({ id: "t-1", fqdn: "alpha.example.com", port: 443 }, { daysRemaining: 10 }),
    ];

    const asc = sortTargetRows(rows, "days_remaining", "asc").map((r) => r.entry.id);
    assert.deepEqual(asc, ["t-1", "t-3", "t-4", "t-2"]);

    // 降順でもタイブレークの向きは昇順共通
    const desc = sortTargetRows(rows, "days_remaining", "desc").map((r) => r.entry.id);
    assert.deepEqual(desc, ["t-1", "t-3", "t-4", "t-2"]);

    // FQDN ソートで同値（大文字小文字差含む）のときはポート昇順→id昇順
    const fqdnSame: TargetListRow[] = [
      makeRow({ id: "id-b", fqdn: "Example.com", port: 443 }),
      makeRow({ id: "id-a", fqdn: "example.com", port: 443 }),
      makeRow({ id: "id-c", fqdn: "example.com", port: 8443 }),
    ];
    assert.deepEqual(
      sortTargetRows(fqdnSame, "fqdn", "desc").map((r) => r.entry.id),
      ["id-a", "id-b", "id-c"]
    );
  });

  it("直接取得値と CT 代表値が listDisplay 経由で同じ土俵で比較される", () => {
    const directRow = makeRow(
      { id: "direct", fqdn: "direct.example.com", kind: "standard" },
      { isCtPrimary: false, daysRemaining: 20, primaryStatusTone: "warning" }
    );
    const ctRow = makeRow(
      { id: "ct", fqdn: "internal.corp.local", kind: "internal" },
      { isCtPrimary: true, daysRemaining: 5, primaryStatusTone: "critical" }
    );

    assert.ok(compareTargetRows(ctRow, directRow, "days_remaining", "asc") < 0);
    assert.ok(compareTargetRows(ctRow, directRow, "status", "asc") < 0);
  });

  it("nextSortState は同一列クリックで向きを反転し、別列クリックで昇順を開始する", () => {
    assert.deepEqual(nextSortState("days_remaining", "asc", "days_remaining"), {
      key: "days_remaining",
      direction: "desc",
    });
    assert.deepEqual(nextSortState("days_remaining", "desc", "days_remaining"), {
      key: "days_remaining",
      direction: "asc",
    });
    assert.deepEqual(nextSortState("days_remaining", "desc", "fqdn"), {
      key: "fqdn",
      direction: "asc",
    });
  });
});

describe("発行者グルーピング（キー正規化・不明末尾・見出し順・フィルタ連動）", () => {
  it("発行者表示文字列を軽く正規化（前後空白除去・連続空白圧縮・小文字化）し、内部キーと不明を分離する", () => {
    assert.equal(
      normalizeIssuerKeyPart("  CN=R11,   O=Let's\tEncrypt  "),
      "cn=r11, o=let's encrypt"
    );
    assert.equal(normalizeIssuerKeyPart("   \t  "), null);

    // 証明書なし -> 発行者不明グループ（内部キーは unknown、表示名は 発行者不明）
    const noCertRow = makeRow({ id: "t-none", fqdn: "none.example.com" });
    const unknownMeta = resolvePrimaryIssuerGroup(noCertRow.entry, noCertRow.display);
    assert.equal(unknownMeta.isUnknown, true);
    assert.equal(unknownMeta.key, UNKNOWN_ISSUER_GROUP_KEY);
    assert.equal(unknownMeta.displayName, UNKNOWN_ISSUER_DISPLAY_NAME);
    assert.notEqual(unknownMeta.key, unknownMeta.displayName);

    // 仮に証明書の発行者名が「発行者不明」や「unknown」でも不明グループと衝突しない
    const literalUnknown = makeRow({
      id: "t-lit",
      fqdn: "lit.example.com",
      latestSnapshot: {
        checkedAt: "2026-12-29T00:00:00Z",
        status: "ok",
        issuer: "unknown",
        san: [],
      },
    });
    const litMeta = resolvePrimaryIssuerGroup(literalUnknown.entry, literalUnknown.display);
    assert.equal(litMeta.isUnknown, false);
    assert.notEqual(litMeta.key, UNKNOWN_ISSUER_GROUP_KEY);

    // CT 主表示（isCtPrimary: true）の場合は CT 代表候補の issuerDisplay を使う
    const ctPrimaryRow = makeRow(
      {
        id: "t-ct",
        fqdn: "int.corp.local",
        kind: "internal",
        latestSnapshot: {
          checkedAt: "2026-12-29T00:00:00Z",
          status: "direct_unreachable",
          san: [],
          ctResult: {
            status: "ok",
            candidates: [],
            issuerGroups: [],
            excludedDirectCount: 0,
            representative: {
              earlyExpiryWarning: false,
              candidate: {
                issuerName: "C=US, O=Let's Encrypt, CN=E5",
                issuerDisplay: "Let's   Encrypt  E5",
                serialNumber: "AA",
                san: ["int.corp.local"],
                notBefore: "2026-12-01T00:00:00Z",
                notAfter: "2027-02-01T00:00:00Z",
                isValidNow: true,
                matchesDirectCert: false,
              },
            },
          },
        },
      },
      { isCtPrimary: true, notAfter: "2027-02-01T00:00:00Z", daysRemaining: 34 }
    );
    const ctMeta = resolvePrimaryIssuerGroup(ctPrimaryRow.entry, ctPrimaryRow.display);
    assert.equal(ctMeta.isUnknown, false);
    assert.equal(ctMeta.key, "issuer:let's encrypt e5");
    assert.equal(ctMeta.displayName, "Let's Encrypt E5");
  });

  it("グループ見出しは最速有効期限の昇順、期限なしだけの既知グループは後ろ、発行者不明は常に最後", () => {
    const rows: TargetListRow[] = [
      // 発行者不明（仮に有効期限が最速でも常に最後）
      makeRow(
        { id: "t-unk", fqdn: "unk.example.com" },
        { notAfter: "2026-01-01T00:00:00Z", daysRemaining: -300 }
      ),
      // 既知だが有効期限なしの行だけを持つグループ
      makeRow(
        {
          id: "t-noexp",
          fqdn: "noexp.example.com",
          latestSnapshot: {
            checkedAt: "2026-12-29T00:00:00Z",
            status: "error",
            issuer: "NoExpiry CA",
            san: [],
          },
        },
        { notAfter: undefined, daysRemaining: undefined, primaryStatusTone: "error" }
      ),
      // 遅い有効期限グループ
      makeRow(
        {
          id: "t-slow",
          fqdn: "slow.example.com",
          latestSnapshot: {
            checkedAt: "2026-12-29T00:00:00Z",
            status: "ok",
            issuer: "DigiCert Global CA",
            san: [],
          },
        },
        { notAfter: "2027-05-01T00:00:00Z", daysRemaining: 120 }
      ),
      // 早い有効期限グループ（表記揺れ 2 件を同一グループへ統合）
      makeRow(
        {
          id: "t-le-2",
          fqdn: "z.example.com",
          latestSnapshot: {
            checkedAt: "2026-12-29T00:00:00Z",
            status: "ok",
            issuer: "  let's   encrypt ",
            san: [],
          },
        },
        { notAfter: "2027-04-01T00:00:00Z", daysRemaining: 90 }
      ),
      makeRow(
        {
          id: "t-le-1",
          fqdn: "a.example.com",
          latestSnapshot: {
            checkedAt: "2026-12-29T00:00:00Z",
            status: "warning",
            issuer: "Let's Encrypt",
            san: [],
          },
        },
        { notAfter: "2027-01-15T00:00:00Z", daysRemaining: 17 }
      ),
    ];

    const groups = groupTargetRowsByIssuer(rows, "fqdn", "desc");
    assert.deepEqual(
      groups.map((g) => ({
        key: g.key,
        displayName: g.displayName,
        isUnknown: g.isUnknown,
        count: g.rows.length,
      })),
      [
        {
          key: "issuer:let's encrypt",
          displayName: "Let's Encrypt",
          isUnknown: false,
          count: 2,
        },
        {
          key: "issuer:digicert global ca",
          displayName: "DigiCert Global CA",
          isUnknown: false,
          count: 1,
        },
        {
          key: "issuer:noexpiry ca",
          displayName: "NoExpiry CA",
          isUnknown: false,
          count: 1,
        },
        {
          key: UNKNOWN_ISSUER_GROUP_KEY,
          displayName: UNKNOWN_ISSUER_DISPLAY_NAME,
          isUnknown: true,
          count: 1,
        },
      ]
    );

    // グループ内は指定ソート（fqdn 降順）が効いていること
    assert.deepEqual(
      groups[0].rows.map((r) => r.entry.fqdn),
      ["z.example.com", "a.example.com"]
    );
  });

  it("検索・種別フィルタと連動し、件数はフィルタ後件数になり 0 件グループは出力されない", () => {
    const allEntries: TargetEntry[] = [
      makeEntry({
        id: "t-1",
        fqdn: "portal.example.com",
        kind: "standard",
        memo: "本番",
        latestSnapshot: {
          checkedAt: "2026-12-29T00:00:00Z",
          status: "ok",
          issuer: "Let's Encrypt",
          san: [],
        },
      }),
      makeEntry({
        id: "t-2",
        fqdn: "cdn.example.com",
        kind: "cloudflare",
        memo: "本番CDN",
        latestSnapshot: {
          checkedAt: "2026-12-29T00:00:00Z",
          status: "warning",
          issuer: "Google Trust Services",
          san: [],
        },
      }),
      makeEntry({
        id: "t-3",
        fqdn: "api.example.com",
        kind: "standard",
        memo: "検証",
        latestSnapshot: {
          checkedAt: "2026-12-29T00:00:00Z",
          status: "ok",
          issuer: "Let's Encrypt",
          san: [],
        },
      }),
    ];

    const displayMap = new Map<string, TargetListDisplay>([
      ["t-1", makeDisplay({ daysRemaining: 60, notAfter: "2027-03-01T00:00:00Z" })],
      ["t-2", makeDisplay({ daysRemaining: 20, notAfter: "2027-01-18T00:00:00Z" })],
      ["t-3", makeDisplay({ daysRemaining: 45, notAfter: "2027-02-12T00:00:00Z" })],
    ]);

    // 種別フィルタ standard + 検索「本番」 -> portal のみ残り、Google Trust Services グループ（0件）は消える
    const filtered = filterTargetEntries(allEntries, "本番", "standard");
    const filteredRows: TargetListRow[] = filtered.map((entry) => ({
      entry,
      display: displayMap.get(entry.id)!,
    }));
    const groups = groupTargetRowsByIssuer(filteredRows, "days_remaining", "asc");

    assert.equal(groups.length, 1);
    assert.equal(groups[0].displayName, "Let's Encrypt");
    assert.equal(groups[0].rows.length, 1);
    assert.equal(groups[0].rows[0].entry.id, "t-1");

    // 検索一致なし -> グループ自体が 0 件
    const emptyFiltered = filterTargetEntries(allEntries, "no-such-host", "all");
    assert.equal(
      groupTargetRowsByIssuer(
        emptyFiltered.map((entry) => ({ entry, display: displayMap.get(entry.id)! })),
        "days_remaining",
        "asc"
      ).length,
      0
    );
  });
});

describe("詳細ペインの前回スナップショット差分判定", () => {
  const baseSnapshot: CertSnapshot = {
    checkedAt: "2026-12-28T00:00:00Z",
    status: "ok",
    issuer: "CN=R11, O=Let's Encrypt",
    notAfter: "2027-03-01T00:00:00Z",
    serialNumber: "01:AA:BB",
    san: [],
  };

  it("前回スナップショットがない場合はすべて false", () => {
    const diff = computeSnapshotDiff(baseSnapshot, undefined);
    assert.deepEqual(diff, {
      status: false,
      issuer: false,
      notAfter: false,
      serialNumber: false,
      hasAnyChange: false,
    });
  });

  it("4項目がすべて同一なら差分なし", () => {
    const latest: CertSnapshot = {
      ...baseSnapshot,
      checkedAt: "2026-12-29T00:00:00Z",
      daysRemaining: 61,
    };
    const diff = computeSnapshotDiff(latest, baseSnapshot);
    assert.deepEqual(diff, {
      status: false,
      issuer: false,
      notAfter: false,
      serialNumber: false,
      hasAnyChange: false,
    });
  });

  it("状態・発行者・有効期限・シリアル番号のそれぞれが変わった項目だけ true になる", () => {
    const latest: CertSnapshot = {
      ...baseSnapshot,
      checkedAt: "2026-12-29T00:00:00Z",
      status: "warning",
      notAfter: "2027-01-15T00:00:00Z",
      serialNumber: "02:CC:DD",
    };
    const diff = computeSnapshotDiff(latest, baseSnapshot);
    assert.deepEqual(diff, {
      status: true,
      issuer: false,
      notAfter: true,
      serialNumber: true,
      hasAnyChange: true,
    });

    const issuerOnly = computeSnapshotDiff(
      { ...baseSnapshot, issuer: "CN=WE1, O=Google Trust Services" },
      baseSnapshot
    );
    assert.deepEqual(issuerOnly, {
      status: false,
      issuer: true,
      notAfter: false,
      serialNumber: false,
      hasAnyChange: true,
    });
  });
});
