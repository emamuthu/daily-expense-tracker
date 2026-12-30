const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const {
  applyMonthlyBillsToDb,
  saveRecurringTemplateInDb,
} = require("../app.js");

function makeSampleDb() {
  return {
    next_id: 100,
    next_template_id: 10,
    recurring_templates: [
      { id: 1, item: "xfinity", category: "Utilities & Telecom", default_amount: 52, day_of_month: 1, active: 1 },
      { id: 2, item: "cocoVet", category: "Pets", default_amount: 70, day_of_month: 1, active: 1 },
      { id: 3, item: "sewage", category: "Utilities & Telecom", default_amount: 60, day_of_month: 1, active: 1 },
    ],
    expenses: [
      // Past month (2026-11)
      { id: 1, expense_date: "2026-11-01", item: "xfinity", category: "Utilities & Telecom", amount: 52, is_recurring: 1, notes: "", created_at: "2026-11-01T00:00:00" },
      { id: 2, expense_date: "2026-11-01", item: "cocoVet", category: "Pets", amount: 70, is_recurring: 1, notes: "", created_at: "2026-11-01T00:00:00" },
      // Present month (2026-12)
      { id: 3, expense_date: "2026-12-01", item: "xfinity", category: "Utilities & Telecom", amount: 52, is_recurring: 1, notes: "", created_at: "2026-12-01T00:00:00" },
      { id: 4, expense_date: "2026-12-01", item: "cocoVet", category: "Pets", amount: 70, is_recurring: 1, notes: "", created_at: "2026-12-01T00:00:00" },
      // Non-recurring entry with same merchant name in present month
      { id: 5, expense_date: "2026-12-15", item: "cocoVet", category: "Pets", amount: 125, is_recurring: 0, notes: "vaccines", created_at: "2026-12-15T00:00:00" },
      // Future months (2027-01, 2027-02)
      { id: 6, expense_date: "2027-01-01", item: "xfinity", category: "Utilities & Telecom", amount: 52, is_recurring: 1, notes: "", created_at: "2026-12-20T00:00:00" },
      { id: 7, expense_date: "2027-02-01", item: "Xfinity", category: "Utilities & Telecom", amount: 52, is_recurring: 1, notes: "", created_at: "2026-12-20T00:00:00" },
      { id: 8, expense_date: "2027-01-01", item: "cocoVet", category: "Pets", amount: 70, is_recurring: 1, notes: "", created_at: "2026-12-20T00:00:00" },
    ],
  };
}

test("Apply Monthly Bills in present month updates default_amount and present/future entries in place without duplicates or past edits", () => {
  const db = makeSampleDb();
  const initialCount = db.expenses.length;

  const res = applyMonthlyBillsToDb(db, {
    year: 2026,
    month: 12,
    presentYearMonth: "2026-12",
    selections: [
      { templateId: 1, checked: true, amount: 65 },
      { templateId: 2, checked: false, amount: 70 },
    ],
  });

  assert.equal(res.inserted, 0);
  assert.equal(res.templatesUpdated, 1);
  assert.equal(res.updatedInTarget, 1);
  assert.equal(res.updatedInOtherMonths, 2);
  assert.equal(db.expenses.length, initialCount, "should not create duplicate entries");

  // Template updated
  assert.equal(db.recurring_templates.find((t) => t.id === 1).default_amount, 65);
  // Past month untouched
  assert.equal(db.expenses.find((e) => e.id === 1).amount, 52);
  // Present & future months updated in place (including case-insensitive 'Xfinity')
  assert.equal(db.expenses.find((e) => e.id === 3).amount, 65);
  assert.equal(db.expenses.find((e) => e.id === 6).amount, 65);
  assert.equal(db.expenses.find((e) => e.id === 7).amount, 65);
});

test("Apply Monthly Bills in a future month (e.g. Jan 2027) updates from that month onward without changing Dec 2026 or past months", () => {
  const db = makeSampleDb();
  const initialCount = db.expenses.length;

  const res = applyMonthlyBillsToDb(db, {
    year: 2027,
    month: 1,
    presentYearMonth: "2026-12",
    selections: [
      { templateId: 1, checked: true, amount: 68.5 },
    ],
  });

  assert.equal(res.inserted, 0);
  assert.equal(res.templatesUpdated, 1);
  assert.equal(res.updatedInTarget, 1); // 2027-01
  assert.equal(res.updatedInOtherMonths, 1); // 2027-02
  assert.equal(db.expenses.length, initialCount, "should not create duplicate entries");
  assert.equal(db.recurring_templates.find((t) => t.id === 1).default_amount, 68.5);

  // Jan 2027 and later updated
  assert.equal(db.expenses.find((e) => e.id === 6).amount, 68.5);
  assert.equal(db.expenses.find((e) => e.id === 7).amount, 68.5);
  // Dec 2026 (earlier than Jan 2027) and Nov 2026 (past) untouched
  assert.equal(db.expenses.find((e) => e.id === 3).amount, 52);
  assert.equal(db.expenses.find((e) => e.id === 1).amount, 52);
});

test("Apply Monthly Bills in a brand-new future month inserts target entry and updates default_amount without altering earlier months", () => {
  const db = makeSampleDb();

  const res = applyMonthlyBillsToDb(db, {
    year: 2027,
    month: 3,
    presentYearMonth: "2026-12",
    selections: [
      { templateId: 1, checked: true, amount: 72 },
    ],
  });

  assert.equal(res.inserted, 1);
  assert.equal(res.templatesUpdated, 1);
  assert.equal(res.updatedInOtherMonths, 0);
  assert.equal(db.recurring_templates.find((t) => t.id === 1).default_amount, 72);

  const marEntries = db.expenses.filter((e) => e.expense_date.startsWith("2027-03") && e.item.toLowerCase() === "xfinity");
  assert.equal(marEntries.length, 1);
  assert.equal(marEntries[0].amount, 72);
  assert.equal(marEntries[0].is_recurring, 1);

  // Earlier months untouched
  assert.equal(db.expenses.find((e) => e.id === 7).amount, 52);
  assert.equal(db.expenses.find((e) => e.id === 6).amount, 52);
  assert.equal(db.expenses.find((e) => e.id === 3).amount, 52);
  assert.equal(db.expenses.find((e) => e.id === 1).amount, 52);
});

test("Apply Monthly Bills never duplicates an existing bill even when checked with unchanged amount", () => {
  const db = makeSampleDb();
  const initialCount = db.expenses.length;

  const res = applyMonthlyBillsToDb(db, {
    year: 2026,
    month: 12,
    presentYearMonth: "2026-12",
    selections: [
      { templateId: 1, checked: true, amount: 52 },
    ],
  });

  assert.equal(res.inserted, 0);
  assert.equal(res.updatedInTarget, 1);
  assert.equal(db.expenses.length, initialCount);
});

test("Apply Monthly Bills never backfills or edits past months", () => {
  const db = makeSampleDb();
  const initialCount = db.expenses.length;

  // Unchanged bill on a past month: does nothing
  const noopRes = applyMonthlyBillsToDb(db, {
    year: 2026,
    month: 10,
    presentYearMonth: "2026-12",
    selections: [
      { templateId: 3, checked: true, amount: 60 },
    ],
  });
  assert.equal(noopRes.totalAffected, 0);
  assert.equal(noopRes.skippedPast, 1);
  assert.equal(db.expenses.length, initialCount);

  // Edited bill on a past month: updates default_amount and present/future only, never touches past
  const editRes = applyMonthlyBillsToDb(db, {
    year: 2026,
    month: 11,
    presentYearMonth: "2026-12",
    selections: [
      { templateId: 1, checked: true, amount: 75 },
    ],
  });
  assert.equal(editRes.inserted, 0);
  assert.equal(editRes.templatesUpdated, 1);
  assert.equal(db.expenses.length, initialCount);
  assert.equal(db.recurring_templates.find((t) => t.id === 1).default_amount, 75);
  assert.equal(db.expenses.find((e) => e.id === 1).amount, 52, "past month 2026-11 must stay 52");
  assert.equal(db.expenses.find((e) => e.id === 3).amount, 75, "present month 2026-12 updated");
  assert.equal(db.expenses.find((e) => e.id === 6).amount, 75, "future month 2027-01 updated");
  assert.equal(db.expenses.find((e) => e.id === 7).amount, 75, "future month 2027-02 updated");
});

test("Apply Monthly Bills and Edit Recurring Bill never overwrite non-recurring expenses with the same name", () => {
  const db = makeSampleDb();

  saveRecurringTemplateInDb(db, {
    id: 2,
    item: "cocoVet",
    default_amount: 85,
    category: "Pets",
    day_of_month: 1,
    presentYearMonth: "2026-12",
  });

  assert.equal(db.recurring_templates.find((t) => t.id === 2).default_amount, 85);
  assert.equal(db.expenses.find((e) => e.id === 2).amount, 70, "past recurring untouched");
  assert.equal(db.expenses.find((e) => e.id === 4).amount, 85, "present recurring updated");
  assert.equal(db.expenses.find((e) => e.id === 8).amount, 85, "future recurring updated");
  assert.equal(db.expenses.find((e) => e.id === 5).amount, 125, "non-recurring entry with same name must stay untouched");
});

test("Edit Recurring Bill propagates renamed bill and amount to present and future months only", () => {
  const db = makeSampleDb();
  const initialCount = db.expenses.length;

  const { entry, updatedCount, updatedMonths } = saveRecurringTemplateInDb(db, {
    id: 1,
    item: "Xfinity Internet",
    default_amount: 64,
    category: "Utilities & Telecom",
    day_of_month: 1,
    presentYearMonth: "2026-12",
  });

  assert.equal(entry.default_amount, 64);
  assert.equal(updatedCount, 3);
  assert.deepEqual(updatedMonths, ["2026-12", "2027-01", "2027-02"]);
  assert.equal(db.expenses.length, initialCount, "should update in place without adding entries");

  // Past month untouched
  assert.equal(db.expenses.find((e) => e.id === 1).item, "xfinity");
  assert.equal(db.expenses.find((e) => e.id === 1).amount, 52);

  // Present and future updated
  assert.equal(db.expenses.find((e) => e.id === 3).item, "Xfinity Internet");
  assert.equal(db.expenses.find((e) => e.id === 3).amount, 64);
  assert.equal(db.expenses.find((e) => e.id === 6).amount, 64);
  assert.equal(db.expenses.find((e) => e.id === 7).amount, 64);
});

test("New Recurring Bill does not backfill past or existing months", () => {
  const db = makeSampleDb();
  const initialCount = db.expenses.length;

  const { entry, updatedCount } = saveRecurringTemplateInDb(db, {
    id: 0,
    item: "Gym",
    default_amount: 45,
    category: "Health & Medical",
    day_of_month: 5,
    presentYearMonth: "2026-12",
  });

  assert.equal(entry.item, "Gym");
  assert.equal(entry.default_amount, 45);
  assert.equal(updatedCount, 0);
  assert.equal(db.expenses.length, initialCount);
});

test("index.html bumps asset version query strings to v=5 and uses Save & Apply Bills button", () => {
  const html = fs.readFileSync(path.join(__dirname, "..", "index.html"), "utf8");
  assert.match(html, /\.\/style\.css\?v=5/);
  assert.match(html, /\.\/app\.js\?v=5/);
  assert.doesNotMatch(html, /\?v=4/);
  assert.match(html, /Save &amp; Apply Bills/);
});
