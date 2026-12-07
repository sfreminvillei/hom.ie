// Global state for Hom.ie (local-first)
const defaultState = {
  schemaVersion: 14,
  household: {
    name: "Mi hogar",
    currency: "CRC"
  },
  users: [],
  services: [],
  abonos: [],
  payments: [],
  tasks: [],
  projects: [],
  responsibilities: [],
  taskTemplates: [],
  routines: [],
  budgets: [],
  expenses: [],
  gastos: [],
  entries: [],
  incomes: [],
  categories: ["Servicios", "Comida", "Transporte"],
  taskCategories: [
    { id: "tc-operational", name: "Operacional", icon: "🧰", color: "", createdAt: "" },
    { id: "tc-finance", name: "Finanzas", icon: "💰", color: "", createdAt: "" },
    { id: "tc-home", name: "Hogar", icon: "🏠", color: "", createdAt: "" }
  ],
  savingsGoals: [],
  sharedExpenses: [],
  sharedExpenseContributions: [],
  financialMovements: [],
  reminders: [],
  inventory: [],
  shoppingLists: [
    {
      id: "sl1",
      name: "Lista principal",
      items: []
    }
  ],
  plants: [],
  pets: [],
  notes: [],
  auditLog: [],
  dataSource: {
    type: "local"
  },
  activeProfileId: ""
};

let state = deepClone(defaultState);
let activeRoommateId = "";
let activeProfileId = "";
const calendarState = {
  year: new Date().getFullYear(),
  month: new Date().getMonth(),
  panel: "day",
  focusDate: todayISO()
};
const agendaState = {
  selectedDate: todayISO()
};
const financeState = {
  budgetMonth: todayISO().slice(0, 7),
  period: "month",
  anchorDate: todayISO(),
  scope: "all",
  personId: ""
};
const uiState = {
  autoSaveEnabled: false,
  navPosition: "top",
  forceWelcomeModal: false,
  welcomeIntroSeen: false
};
const securityState = {
  envelope: null,
  unlocked: false,
  currentUser: null,
  dekKey: null,
  lastSelectedUserId: "",
  legacyDraft: null
};
let activeMainSection = "section-dashboard";
let activeTasksView = "calendar";
let activeFinanceExpenseView = "general";
let activeExpensePane = "items";
let activeNotesView = "list";
let activeRoommateView = "profiles";
let activeConfigView = "general";
let activeDashboardView = "overview";
const STORAGE_ENCRYPTED_KEY = "homie-encrypted-db";
const STORAGE_LAST_USER_KEY = "homie-last-user-id";
const DEMO_PASSPHRASE = "homie-demo";
const recurrenceCache = new Map();

function qs(selector) {
  return document.querySelector(selector);
}

function qsa(selector) {
  return Array.from(document.querySelectorAll(selector));
}

function deepClone(obj) {
  return JSON.parse(JSON.stringify(obj));
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function randomId(prefix) {
  const bytes = new Uint8Array(8);
  crypto.getRandomValues(bytes);
  return `${prefix}-${Array.from(bytes).map((b) => b.toString(16).padStart(2, "0")).join("")}`;
}

function toBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  bytes.forEach((byte) => {
    binary += String.fromCharCode(byte);
  });
  return btoa(binary);
}

function fromBase64(base64) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

async function generateDEK() {
  return crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"]
  );
}

function hasCryptoSupport() {
  return typeof window !== "undefined"
    && Boolean(window.crypto)
    && Boolean(window.crypto.subtle)
    && typeof window.isSecureContext === "boolean"
    && window.isSecureContext;
}

function ensureCryptoSupport() {
  if (hasCryptoSupport()) return true;
  showToast("Error: para crear o abrir la base encriptada necesitas HTTPS o localhost.", "error");
  return false;
}

async function deriveKEK(passphrase, saltBuffer, iterations = 150000) {
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    encoder.encode(passphrase),
    { name: "PBKDF2" },
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      hash: "SHA-256",
      salt: saltBuffer,
      iterations
    },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"]
  );
}

async function encryptJSONWithKey(payload, key) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = encoder.encode(JSON.stringify(payload));
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plaintext);
  return {
    ivB64: toBase64(iv.buffer),
    ciphertextB64: toBase64(ciphertext)
  };
}

async function decryptJSONWithKey(ivB64, ciphertextB64, key) {
  const iv = new Uint8Array(fromBase64(ivB64));
  const ciphertext = fromBase64(ciphertextB64);
  const plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext);
  return JSON.parse(decoder.decode(plaintext));
}

async function wrapDEKForUser(dekKey, passphrase) {
  const rawDEK = await crypto.subtle.exportKey("raw", dekKey);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const kek = await deriveKEK(passphrase, salt.buffer, 150000);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const wrappedDEK = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, kek, rawDEK);
  return {
    kdf: {
      name: "PBKDF2",
      hash: "SHA-256",
      iterations: 150000,
      saltB64: toBase64(salt.buffer)
    },
    wrap: {
      alg: "AES-GCM",
      ivB64: toBase64(iv.buffer),
      wrappedDEKB64: toBase64(wrappedDEK)
    }
  };
}

async function unwrapDEKForUser(passphrase, keyring) {
  const salt = fromBase64(keyring.kdf.saltB64);
  const kek = await deriveKEK(passphrase, salt, keyring.kdf.iterations || 150000);
  const iv = new Uint8Array(fromBase64(keyring.wrap.ivB64));
  const wrapped = fromBase64(keyring.wrap.wrappedDEKB64);
  const rawDEK = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, kek, wrapped);
  return crypto.subtle.importKey("raw", rawDEK, { name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
}

function getAbonos() {
  if (!Array.isArray(state.abonos)) {
    state.abonos = [];
  }
  return state.abonos;
}

function getEntries() {
  if (!Array.isArray(state.entries)) {
    const legacy = Array.isArray(state.incomes) ? state.incomes : [];
    state.entries = legacy.map((item) => ({ ...item }));
  }
  return state.entries;
}

function getAbonoTargets() {
  const serviceTargets = state.services.map((service) => ({
    value: `servicio:${service.id}`,
    label: `Gasto: ${service.name}`
  }));
  const expenseTargets = state.expenses.map((expense) => ({
    value: `gasto:${expense.id}`,
    label: `Gasto puntual: ${expense.category || "Gasto"}`
  }));
  const sharedTargets = state.sharedExpenses.map((expense) => ({
    value: `gastoCompartido:${expense.id}`,
    label: `Compartido: ${expense.name}`
  }));
  const goalTargets = state.savingsGoals.map((goal) => ({
    value: `meta:${goal.id}`,
    label: `Meta: ${goal.name}`
  }));
  return [...serviceTargets, ...expenseTargets, ...sharedTargets, ...goalTargets];
}

function parseAbonoTarget(value) {
  const [targetType, targetId] = String(value || "").split(":");
  return { targetType: targetType || "", targetId: targetId || "" };
}

function getAbonoTargetLabel(abono) {
  if (!abono) return "Objetivo";
  if (abono.targetType === "servicio") {
    return getServiceName(abono.targetId);
  }
  if (abono.targetType === "gastoCompartido") {
    const expense = state.sharedExpenses.find((item) => item.id === abono.targetId);
    return expense ? expense.name : "Gasto compartido";
  }
  if (abono.targetType === "gasto") {
    const expense = state.expenses.find((item) => item.id === abono.targetId);
    return expense ? expense.category || "Gasto puntual" : "Gasto puntual";
  }
  if (abono.targetType === "meta") {
    const goal = state.savingsGoals.find((item) => item.id === abono.targetId);
    return goal ? `Meta: ${goal.name}` : "Meta";
  }
  return "Objetivo";
}

function generateId(prefix) {
  return `${prefix}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 7)}`;
}

function todayISO() { return localDateISO(new Date()); }
function localDateISO(value) {
  const date = value instanceof Date ? value : new Date(value);
  if (!Number.isFinite(date.getTime())) return "";
  return `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())}`;
}

function nowISO() {
  return new Date().toISOString();
}

function normalizeNameKey(value) {
  return String(value || "")
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .trim()
    .replace(/\s+/g, " ");
}

function suggestCategoryIcon(name) {
  const key = normalizeNameKey(name);
  if (!key) return "🏷️";
  const map = [
    { terms: ["pago", "factura", "servicio", "finanza", "dinero", "alquiler"], icon: "💰" },
    { terms: ["compra", "inventario", "stock", "super"], icon: "🛒" },
    { terms: ["planta", "riego", "jardin"], icon: "🪴" },
    { terms: ["mascota", "perro", "gato", "comida"], icon: "🐾" },
    { terms: ["limpieza", "hogar", "orden"], icon: "🧹" },
    { terms: ["salud", "medico", "medicina"], icon: "🩺" }
  ];
  const hit = map.find((entry) => entry.terms.some((term) => key.includes(term)));
  return hit ? hit.icon : "🏷️";
}

function showToast(message, type = "success") {
  const region = qs("#toast-region");
  if (!region) return;
  const toast = document.createElement("div");
  toast.className = `toast ${type === "error" ? "toast-error" : ""}`.trim();
  toast.textContent = type !== "error" && /guardad[oa]/i.test(message)
    ? message.replace(/guardad[oa]/ig, "actualizado") + (uiState.autoSaveEnabled ? " · Revisá el estado de guardado arriba." : " · Cambios sin guardar: usá Guardar ahora.")
    : message;
  region.appendChild(toast);
  window.setTimeout(() => {
    toast.remove();
  }, 2600);
}

function getAuditActor() {
  if (securityState.currentUser) {
    return {
      actorUserId: securityState.currentUser.userId || "",
      actorRole: normalizeRoleSlug(securityState.currentUser.role || "")
    };
  }
  const profile = getActiveProfile();
  if (profile) {
    return {
      actorUserId: profile.id || "",
      actorRole: normalizeRoleSlug(profile.role || "")
    };
  }
  return { actorUserId: "", actorRole: "unknown" };
}

function addAuditLog(action, entityType, entityId, summary) {
  if (!Array.isArray(state.auditLog)) {
    state.auditLog = [];
  }
  const actor = getAuditActor();
  state.auditLog.push({
    id: generateId("audit"),
    ts: nowISO(),
    actorUserId: actor.actorUserId,
    actorRole: actor.actorRole,
    action,
    entityType,
    entityId: entityId || "",
    summary: summary || ""
  });
}

function focusForm(targetSelector) {
  const target = qs(targetSelector);
  if (!target) return;
  const focusable = target.matches("input, select, textarea, button")
    ? target
    : target.querySelector("input, select, textarea, button");
  if (focusable) {
    target.scrollIntoView({ behavior: "smooth", block: "start" });
    focusable.focus({ preventScroll: true });
  }
}

function renderEmptyState(text, targetSelector, buttonText) {
  return `
    <div class="empty-state">
      <p>${text}</p>
      <button type="button" class="btn btn-ghost btn-sm" data-action="empty-focus" data-target="${targetSelector}">${buttonText}</button>
    </div>
  `;
}

function renderEmptyTableRow(colspan, text, targetSelector, buttonText) {
  return `
    <tr>
      <td colspan="${colspan}">
        ${renderEmptyState(text, targetSelector, buttonText)}
      </td>
    </tr>
  `;
}

function buildImportSummary(data) {
  const counts = getDataCounts(data);
  return [
    { label: "Perfiles", value: counts.users },
    { label: "Gastos", value: counts.gastos || counts.services + counts.expenses },
    { label: "Abonos", value: counts.abonos },
    { label: "Presupuestos", value: counts.budgets },
    { label: "Gastos puntuales", value: counts.expenses },
    { label: "Ganancias", value: counts.entries },
    { label: "Metas", value: counts.savingsGoals },
    { label: "Gastos compartidos", value: counts.sharedExpenses },
    { label: "Tareas", value: counts.tasks },
    { label: "Proyectos", value: counts.projects },
    { label: "Responsabilidades", value: counts.responsibilities },
    { label: "Rutinas legacy", value: counts.taskTemplates },
    { label: "Inventario", value: counts.inventory },
    { label: "Compras", value: counts.shoppingItems },
    { label: "Plantas", value: counts.plants },
    { label: "Mascotas", value: counts.pets },
    { label: "Notas", value: counts.notes }
  ];
}

function getDataCounts(data) {
  const shoppingItems = Array.isArray(data.shoppingLists)
    ? data.shoppingLists.reduce((sum, list) => sum + (Array.isArray(list.items) ? list.items.length : 0), 0)
    : 0;
  return {
    users: Array.isArray(data.users) ? data.users.length : 0,
    services: Array.isArray(data.services) ? data.services.length : 0,
    gastos: Array.isArray(data.gastos) ? data.gastos.length : 0,
    abonos: Array.isArray(data.abonos)
      ? data.abonos.length
      : (Array.isArray(data.payments) ? data.payments.length : (Array.isArray(data.pagos) ? data.pagos.length : 0)),
    budgets: Array.isArray(data.budgets) ? data.budgets.length : 0,
    expenses: Array.isArray(data.expenses) ? data.expenses.length : 0,
    entries: Array.isArray(data.entries)
      ? data.entries.length
      : (Array.isArray(data.incomes) ? data.incomes.length : (Array.isArray(data.entradas) ? data.entradas.length : 0)),
    savingsGoals: Array.isArray(data.savingsGoals) ? data.savingsGoals.length : 0,
    sharedExpenses: Array.isArray(data.sharedExpenses) ? data.sharedExpenses.length : 0,
    tasks: Array.isArray(data.tasks) ? data.tasks.length : 0,
    projects: Array.isArray(data.projects) ? data.projects.length : 0,
    responsibilities: Array.isArray(data.responsibilities) ? data.responsibilities.length : 0,
    taskTemplates: Array.isArray(data.taskTemplates) ? data.taskTemplates.length : 0,
    inventory: Array.isArray(data.inventory) ? data.inventory.length : 0,
    shoppingItems,
    plants: Array.isArray(data.plants) ? data.plants.length : 0,
    pets: Array.isArray(data.pets) ? data.pets.length : 0,
    notes: Array.isArray(data.notes) ? data.notes.length : 0
  };
}

function monthKeyFromDate(dateString) {
  if (dateString && dateString.length >= 7) {
    return dateString.slice(0, 7);
  }
  return todayISO().slice(0, 7);
}

function parseMonthKey(monthKey) {
  const [year, month] = String(monthKey || "").split("-");
  return {
    year: Number(year) || new Date().getFullYear(),
    month: (Number(month) || new Date().getMonth() + 1) - 1
  };
}

function dateValue(dateString) {
  return new Date(`${dateString}T00:00:00`).getTime();
}

function addDays(dateString, days) {
  const date = new Date(`${dateString}T12:00:00`);
  date.setDate(date.getDate() + days);
  return localDateISO(date);
}

function addMonths(dateString, months) {
  const date = new Date(`${dateString}T12:00:00`);
  const day = date.getDate();
  date.setDate(1);
  date.setMonth(date.getMonth() + months);
  date.setDate(Math.min(day, new Date(date.getFullYear(), date.getMonth() + 1, 0).getDate()));
  return localDateISO(date);
}

function getMonthDateRange(monthKey) {
  const { year, month } = parseMonthKey(monthKey);
  const start = `${year}-${pad2(month + 1)}-01`;
  const end = `${year}-${pad2(month + 1)}-${pad2(new Date(year, month + 1, 0).getDate())}`;
  return { start, end };
}

function normalizeBudget(budget) {
  const month = budget.month || monthKeyFromDate(budget.startDate || todayISO());
  const monthRange = getMonthDateRange(month);
  const startDate = budget.startDate || monthRange.start;
  const endDate = budget.endDate || monthRange.end;
  return {
    ...budget,
    id: budget.id || generateId("budget"),
    title: budget.title || budget.name || budget.category || "Presupuesto",
    category: budget.category || budget.title || "General",
    amount: Number(budget.amount || 0),
    spentAmount: Number(budget.spentAmount || 0),
    month,
    startDate,
    endDate,
    renewal: budget.renewal || budget.renewalPeriod || "none",
    scope: budget.scope || "household",
    ownerId: budget.ownerId || "",
    linkedExpenses: Array.isArray(budget.linkedExpenses) ? budget.linkedExpenses : [],
    archived: Boolean(budget.archived),
    createdAt: budget.createdAt || nowISO(),
    updatedAt: budget.updatedAt || budget.createdAt || nowISO()
  };
}

function toIsoDateTime(date, time = "00:00") {
  const safeDate = date || todayISO();
  const safeTime = time || "00:00";
  return new Date(`${safeDate}T${safeTime}:00`).toISOString();
}

function isoToDate(iso) {
  if (!iso) return "";
  if (/^\d{4}-\d{2}-\d{2}$/.test(String(iso))) return String(iso);
  return localDateISO(new Date(iso));
}

function isoToTime(iso) {
  if (!iso || !String(iso).includes("T")) return "";
  const date = new Date(iso);
  return Number.isFinite(date.getTime()) ? `${pad2(date.getHours())}:${pad2(date.getMinutes())}` : "";
}

function normalizeDayStartIso(date) {
  return toIsoDateTime(date, "00:00");
}

function normalizeDayEndIso(date) {
  return toIsoDateTime(addDays(date || todayISO(), 1), "00:00");
}

function ensureEndAfterStart(startIso, endIso, fallbackMin = 30) {
  const start = new Date(startIso).getTime();
  const end = new Date(endIso).getTime();
  if (Number.isFinite(start) && Number.isFinite(end) && end >= start) {
    return endIso;
  }
  return new Date(start + fallbackMin * 60000).toISOString();
}

function mapLegacyRecurrenceToTaskEvent(value, task = {}) {
  const parsed = parseRecurrence(value || task?.recurrence?.rule || "none");
  const startDate = task?.due?.date || task?.dueDate || isoToDate(task.start) || todayISO();
  const base = {
    enabled: parsed !== "none",
    ruleType: parsed === "none" ? "daily" : parsed,
    interval: 1,
    daysOfWeek: [],
    range: {
      startDate,
      endDate: null
    }
  };
  if (parsed === "custom") {
    base.interval = Number(task?.recurrence?.interval || task?.customInterval || 1) || 1;
    base.daysOfWeek = Array.isArray(task?.recurrence?.byWeekday)
      ? task.recurrence.byWeekday.map((n) => Number(n)).filter((n) => Number.isInteger(n) && n >= 0 && n <= 6)
      : [];
  }
  if (parsed === "biweekly") {
    base.ruleType = "biweekly";
    base.interval = 2;
  }
  return base;
}

function normalizeTaskEventRecurrence(recurrence, task = {}) {
  if (!recurrence || typeof recurrence !== "object") {
    return mapLegacyRecurrenceToTaskEvent("none", task);
  }
  if (Object.prototype.hasOwnProperty.call(recurrence, "enabled") && Object.prototype.hasOwnProperty.call(recurrence, "ruleType")) {
    return {
      enabled: Boolean(recurrence.enabled),
      ruleType: ["daily", "weekly", "biweekly", "monthly", "yearly", "custom"].includes(recurrence.ruleType)
        ? recurrence.ruleType
        : "daily",
      interval: Math.max(1, Number(recurrence.interval || 1)),
      daysOfWeek: Array.isArray(recurrence.daysOfWeek)
        ? recurrence.daysOfWeek.map((n) => Number(n)).filter((n) => Number.isInteger(n) && n >= 0 && n <= 6)
        : [],
      range: {
        startDate: recurrence.range?.startDate || task?.due?.date || task?.dueDate || isoToDate(task.start) || todayISO(),
        endDate: recurrence.range?.endDate || null
      }
    };
  }
  const mapped = mapLegacyRecurrenceToTaskEvent(recurrence.rule || recurrence || "none", task);
  if (recurrence.end && recurrence.end.type === "onDate" && recurrence.end.until) {
    mapped.range.endDate = recurrence.end.until;
  }
  if (Array.isArray(recurrence.byWeekday)) {
    mapped.daysOfWeek = recurrence.byWeekday.map((n) => Number(n)).filter((n) => Number.isInteger(n) && n >= 0 && n <= 6);
  }
  if (recurrence.interval) {
    mapped.interval = Math.max(1, Number(recurrence.interval) || 1);
  }
  return mapped;
}

function recurrenceToLegacy(recurrence) {
  if (!recurrence || !recurrence.enabled) {
    return { rule: "none", end: { type: "never" } };
  }
  const rule = recurrence.ruleType === "biweekly"
    ? "weekly"
    : (recurrence.ruleType || "daily");
  return {
    rule,
    interval: Math.max(1, Number(recurrence.interval || (recurrence.ruleType === "biweekly" ? 2 : 1))),
    byWeekday: Array.isArray(recurrence.daysOfWeek) ? recurrence.daysOfWeek : undefined,
    end: recurrence.range?.endDate
      ? { type: "onDate", until: recurrence.range.endDate }
      : { type: "never" }
  };
}

function normalizeAllDay(event) {
  if (!event || typeof event !== "object") return event;
  if (!event.allDay) return event;
  const startDate = isoToDate(event.start) || todayISO();
  event.start = normalizeDayStartIso(startDate);
  event.end = normalizeDayEndIso(startDate);
  return event;
}

function validateEvent(event) {
  const errors = [];
  if (!event.title || !String(event.title).trim()) errors.push("Título obligatorio.");
  if (!event.start) errors.push("Fecha/hora inicial obligatoria.");
  if (!event.end) errors.push("Fecha/hora final obligatoria.");
  if (event.start && event.end && new Date(event.end).getTime() < new Date(event.start).getTime()) {
    errors.push("La fecha/hora final debe ser mayor o igual al inicio.");
  }
  if (event.recurrence?.enabled && event.recurrence?.range?.endDate && event.recurrence?.range?.startDate) {
    if (dateValue(event.recurrence.range.endDate) < dateValue(event.recurrence.range.startDate)) {
      errors.push("El fin de recurrencia no puede ser menor al inicio.");
    }
  }
  return { valid: errors.length === 0, errors };
}

function dateMonthDiff(fromDate, toDate) {
  const a = new Date(`${fromDate}T00:00:00`);
  const b = new Date(`${toDate}T00:00:00`);
  return (b.getFullYear() - a.getFullYear()) * 12 + (b.getMonth() - a.getMonth());
}

function dateYearDiff(fromDate, toDate) {
  const a = new Date(`${fromDate}T00:00:00`);
  const b = new Date(`${toDate}T00:00:00`);
  return b.getFullYear() - a.getFullYear();
}

function clampDayToMonth(year, monthIndex, day) {
  return Math.min(day, new Date(year, monthIndex + 1, 0).getDate());
}

function isOccurrenceOnDate(event, date) {
  const startDate = isoToDate(event.start);
  if (!startDate) return false;
  if (!event.recurrence?.enabled) return startDate === date;
  const rec = event.recurrence;
  const rangeStart = rec.range?.startDate || startDate;
  const rangeEnd = rec.range?.endDate || null;
  if (dateValue(date) < dateValue(rangeStart)) return false;
  if (rangeEnd && dateValue(date) > dateValue(rangeEnd)) return false;
  const interval = Math.max(1, Number(rec.interval || 1));
  const weekday = new Date(`${date}T00:00:00`).getDay();
  if (rec.ruleType === "daily") {
    const days = Math.floor((dateValue(date) - dateValue(rangeStart)) / 86400000);
    return days % interval === 0;
  }
  if (rec.ruleType === "weekly" || rec.ruleType === "biweekly" || rec.ruleType === "custom") {
    const weeks = Math.floor((dateValue(date) - dateValue(rangeStart)) / (86400000 * 7));
    const expectedInterval = rec.ruleType === "biweekly" ? 2 : interval;
    const selectedDays = Array.isArray(rec.daysOfWeek) && rec.daysOfWeek.length > 0
      ? rec.daysOfWeek
      : [new Date(`${startDate}T00:00:00`).getDay()];
    return weeks >= 0 && weeks % expectedInterval === 0 && selectedDays.includes(weekday);
  }
  if (rec.ruleType === "monthly") {
    const monthsDiff = dateMonthDiff(rangeStart, date);
    const day = new Date(`${startDate}T00:00:00`).getDate();
    const d = new Date(`${date}T00:00:00`);
    const target = clampDayToMonth(d.getFullYear(), d.getMonth(), day);
    return monthsDiff >= 0 && monthsDiff % interval === 0 && d.getDate() === target;
  }
  if (rec.ruleType === "yearly") {
    const yearsDiff = dateYearDiff(rangeStart, date);
    const s = new Date(`${startDate}T00:00:00`);
    const d = new Date(`${date}T00:00:00`);
    const day = clampDayToMonth(d.getFullYear(), s.getMonth(), s.getDate());
    return yearsDiff >= 0 && yearsDiff % interval === 0 && d.getMonth() === s.getMonth() && d.getDate() === day;
  }
  return false;
}

function expandRecurrence(event, rangeStart, rangeEnd) {
  const key = `${event.id}|${rangeStart}|${rangeEnd}|${event.updatedAt || event.createdAt || ""}`;
  if (recurrenceCache.has(key)) {
    return recurrenceCache.get(key).map((item) => ({ ...item }));
  }
  const out = [];
  const startDate = isoToDate(event.start);
  if (!startDate) return out;
  const start = rangeStart || startDate;
  const end = rangeEnd || start;
  const spanMs = Math.max(0, new Date(event.end).getTime() - new Date(event.start).getTime());
  let cursor = start;
  let guard = 0;
  while (dateValue(cursor) <= dateValue(end) && guard < 1200) {
    if (isOccurrenceOnDate(event, cursor)) {
      const startTime = isoToTime(event.start) || "00:00";
      const instanceStart = event.allDay ? normalizeDayStartIso(cursor) : toIsoDateTime(cursor, startTime);
      const instanceEnd = event.allDay
        ? normalizeDayEndIso(cursor)
        : new Date(new Date(instanceStart).getTime() + Math.max(60000, spanMs)).toISOString();
      out.push({
        taskId: event.id,
        start: instanceStart,
        end: instanceEnd,
        date: isoToDate(instanceStart),
        time: event.allDay ? "" : isoToTime(instanceStart),
        allDay: Boolean(event.allDay)
      });
    }
    cursor = addDays(cursor, 1);
    guard += 1;
  }
  recurrenceCache.set(key, out);
  return out.map((item) => ({ ...item }));
}

function nextOccurrence(event, fromDate) {
  const start = fromDate || todayISO();
  const end = addDays(start, 366 * 3);
  const instances = expandRecurrence(event, start, end);
  return instances.length > 0 ? instances[0].start : null;
}

function getPeriodRange(period, anchorDate) {
  const base = anchorDate || todayISO();
  const date = new Date(`${base}T00:00:00`);
  if (period === "day") {
    return { start: base, end: base };
  }
  if (period === "week") {
    const day = (date.getDay() + 6) % 7;
    const start = addDays(base, -day);
    const end = addDays(start, 6);
    return { start, end };
  }
  if (period === "fortnight") {
    const dayOfMonth = date.getDate();
    if (dayOfMonth <= 15) {
      const start = `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-01`;
      const end = `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-15`;
      return { start, end };
    }
    const start = `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-16`;
    const end = `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(new Date(date.getFullYear(), date.getMonth() + 1, 0).getDate())}`;
    return { start, end };
  }
  const start = `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-01`;
  const end = `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(new Date(date.getFullYear(), date.getMonth() + 1, 0).getDate())}`;
  return { start, end };
}

function isDateBetween(date, start, end) {
  if (!date) return false;
  const value = dateValue(date);
  return value >= dateValue(start) && value <= dateValue(end);
}

function matchesScopeAndPerson(item, scope, personId) {
  const itemScope = item.scope || "household";
  if (scope === "household") return itemScope === "household";
  if (scope === "personal") {
    if (itemScope !== "personal") return false;
    if (personId) return item.ownerId === personId;
    return true;
  }
  return true;
}

function isBudgetActiveInMonth(budget, monthKey) {
  if (budget.archived) return false;
  const range = getMonthDateRange(monthKey || monthKeyFromDate(todayISO()));
  const start = budget.startDate || range.start;
  const end = budget.endDate || range.end;
  return dateValue(start) <= dateValue(range.end) && dateValue(end) >= dateValue(range.start);
}

function getBudgetExpenses(budget) {
  const start = budget.startDate || getMonthDateRange(budget.month).start;
  const end = budget.endDate || getMonthDateRange(budget.month).end;
  return state.expenses.filter((expense) => {
    const sameCategory = normalizeNameKey(expense.category) === normalizeNameKey(budget.category);
    const explicitlyLinked = expense.presupuestoId === budget.id || expense.linkedBudgetId === budget.id;
    return (sameCategory || explicitlyLinked)
      && isDateBetween(expense.date, start, end)
      && (expense.scope || "household") === (budget.scope || "household")
      && ((budget.scope || "household") !== "personal" || expense.ownerId === budget.ownerId);
  });
}

function getBudgetMetrics(budget) {
  const spent = getBudgetExpenses(budget).reduce((sum, expense) => sum + Number(expense.amount || 0), 0);
  const assigned = Number(budget.amount || 0);
  const remaining = assigned - spent;
  const progress = assigned > 0 ? Math.min(100, Math.max(0, (spent / assigned) * 100)) : 0;
  const expired = Boolean(budget.endDate) && dateValue(budget.endDate) < dateValue(todayISO());
  return { assigned, spent, remaining, progress, expired };
}

function getNextBudgetPeriod(budget) {
  const start = budget.startDate || getMonthDateRange(budget.month).start;
  const end = budget.endDate || getMonthDateRange(budget.month).end;
  const nextStart = addDays(end, 1);
  const renewal = budget.renewal || "none";
  if (renewal === "weekly") return { startDate: nextStart, endDate: addDays(nextStart, 6) };
  if (renewal === "biweekly") return { startDate: nextStart, endDate: addDays(nextStart, 13) };
  if (renewal === "monthly") {
    const nextEnd = addDays(addMonths(nextStart, 1), -1);
    return { startDate: nextStart, endDate: nextEnd };
  }
  const lengthDays = Math.max(1, Math.round((dateValue(end) - dateValue(start)) / 86400000) + 1);
  return { startDate: nextStart, endDate: addDays(nextStart, lengthDays - 1) };
}

function renewBudget(budget, mode = "zero") {
  const metrics = getBudgetMetrics(budget);
  const period = getNextBudgetPeriod(budget);
  const baseAmount = Number(budget.amount || 0);
  const leftover = Math.max(0, metrics.remaining);
  const renewed = normalizeBudget({
    ...budget,
    id: generateId("budget"),
    amount: mode === "leftover" ? baseAmount + leftover : baseAmount,
    month: monthKeyFromDate(period.startDate),
    startDate: period.startDate,
    endDate: period.endDate,
    archived: false,
    createdAt: nowISO(),
    updatedAt: nowISO()
  });
  budget.archived = true;
  budget.updatedAt = nowISO();
  state.budgets.push(renewed);
  return renewed;
}

function clampDay(value, year, month) {
  const daysInMonth = new Date(year, month + 1, 0).getDate();
  const day = Number(value);
  if (!Number.isFinite(day) || day <= 0) return 1;
  return Math.min(Math.max(1, Math.floor(day)), daysInMonth);
}

function getMainShoppingList() {
  if (!Array.isArray(state.shoppingLists) || state.shoppingLists.length === 0) {
    state.shoppingLists = deepClone(defaultState.shoppingLists);
  }
  return state.shoppingLists[0];
}

function getUserName(userId) {
  const user = state.users.find((u) => u.id === userId);
  return user ? user.name : "Sin asignar";
}

function getDefaultOwnerId() {
  const owner = state.users.find((user) => user.role === "Owner");
  if (owner) return owner.id;
  return state.users.length > 0 ? state.users[0].id : "";
}

function getServiceName(serviceId) {
  const service = state.services.find((s) => s.id === serviceId);
  return service ? service.name : "Servicio";
}

function getUnifiedGastos() {
  const mappedServices = state.services.map((item) => ({
    id: item.id,
    sourceKind: "servicio",
    nombre: item.name,
    descripcion: item.description || "",
    monto: Number(item.estimatedAmount || 0),
    fecha: item.expenseDate || "",
    isService: item.isService !== false || normalizeNameKey(item.category) === normalizeNameKey("Servicios"),
    categoria: item.category || "Servicios",
    scope: item.scope || "household",
    isRecurrente: item.frecuenciaGasto !== "no-recurrente",
    isShared: Boolean(item.esCompartido),
    amountType: item.tipoMonto || "fixed",
    dueDay: item.dueDay || "",
    recurrence: item.recurrence || "monthly",
    payerId: item.payerId || ""
  }));
  const mappedExpenses = state.expenses.map((item) => ({
    id: item.id,
    sourceKind: "expense",
    nombre: item.category || "Gasto",
    monto: Number(item.amount || 0),
    fecha: item.date || "",
    isService: false,
    categoria: item.category || "General",
    isRecurrente: false,
    isShared: false,
    amountType: "fixed",
    dueDay: "",
    recurrence: "none"
  }));
  const mappedShared = state.sharedExpenses.map((item) => ({
    id: item.id,
    sourceKind: "shared",
    nombre: item.name || "Compartido",
    monto: Number(item.totalAmount || 0),
    fecha: "",
    isService: false,
    categoria: item.category || "Compartidos",
    isRecurrente: true,
    isShared: true,
    amountType: "fixed",
    dueDay: item.schedule && item.schedule.dueDay ? item.schedule.dueDay : "",
    recurrence: "monthly"
  }));
  return [...mappedServices, ...mappedExpenses, ...mappedShared];
}

function syncGastosSnapshot() {
  state.gastos = getUnifiedGastos().map((item) => ({
    id: item.id,
    sourceKind: item.sourceKind,
    name: item.nombre,
    category: item.categoria || "",
    amount: item.monto,
    date: item.fecha,
    isService: item.isService,
    isRecurrente: item.isRecurrente,
    isShared: item.isShared,
    amountType: item.amountType,
    dueDay: item.dueDay,
    recurrence: item.recurrence
  }));
}

function syncFinancialMovementsSnapshot() {
  const incomeMovements = getEntries().map((entry) => ({
    id: `income:${entry.id}`,
    sourceId: entry.id,
    sourceModule: "finance",
    type: "income",
    amount: Number(entry.amount || 0),
    date: entry.date || todayISO(),
    category: entry.category || entry.source || "Ingreso",
    scope: entry.scope || "household",
    profileId: entry.ownerId || "",
    notes: entry.source || ""
  }));
  const expenseMovements = state.expenses.map((expense) => ({
    id: `expense:${expense.id}`,
    sourceId: expense.id,
    sourceModule: "finance",
    type: "expense",
    amount: Number(expense.amount || 0),
    date: expense.date || todayISO(),
    category: expense.category || "Gasto",
    scope: expense.scope || "household",
    profileId: expense.ownerId || "",
    linkedBudgetId: expense.presupuestoId || "",
    notes: expense.note || ""
  }));
  const contributionMovements = getAbonos().map((abono) => ({
    id: `contribution:${abono.id}`,
    sourceId: abono.id,
    sourceModule: "finance",
    type: abono.targetType === "meta" ? "saving/deposit" : "contribution/payment",
    amount: Number(abono.monto || 0),
    date: abono.fecha || todayISO(),
    category: getAbonoTargetLabel(abono),
    scope: "household",
    profileId: abono.roommateId || "",
    linkedEntity: { type: abono.targetType, id: abono.targetId },
    notes: abono.nota || ""
  }));
  state.financialMovements = [...incomeMovements, ...expenseMovements, ...contributionMovements];
}

function getCurrency() {
  return state.household && state.household.currency ? state.household.currency : "";
}

function formatAmount(value) {
  const amount = Number(value) || 0;
  const currency = getCurrency();
  const fractionDigits = currency === "CRC" ? 0 : 2;
  const formatted = new Intl.NumberFormat("es-CR", {
    minimumFractionDigits: fractionDigits,
    maximumFractionDigits: fractionDigits
  }).format(amount);
  return `${formatted} ${currency}`.trim();
}

function getRecurrenceLabel(recurrence) {
  if (recurrence === "none") return "Sin renovación";
  if (recurrence === "weekly") return "Semanal";
  if (recurrence === "biweekly") return "Quincenal";
  if (recurrence === "daily") return "Diaria";
  if (recurrence === "yearly") return "Anual";
  return "Mensual";
}

function getTemplateFrequencyLabel(template) {
  const frequency = String(template.frequency || "once");
  if (frequency === "once") return "Una sola vez";
  if (frequency === "daily") return "Diaria";
  if (frequency === "weekly") return "Semanal";
  if (frequency === "monthly") return "Mensual";
  if (frequency === "custom") {
    const days = Array.isArray(template.customDays) ? template.customDays : [];
    if (days.length > 0) return `Personalizada (${days.length} dias)`;
    if (template.customInterval) return `Cada ${template.customInterval} dias`;
    return "Personalizada";
  }
  return frequency;
}

function getServiceAmountForMonth(service, monthKey) {
  const periodKey = monthKey || monthKeyFromDate(todayISO());
  if ((service.tipoMonto || "fixed") !== "variable") {
    return Number(service.estimatedAmount) || 0;
  }
  const entry = (service.montosPorMes || []).find((item) => item.month === periodKey);
  return entry ? Number(entry.amount) || 0 : 0;
}

function setServiceAmountForMonth(service, monthKey, amount) {
  if (!service) return;
  if (!Array.isArray(service.montosPorMes)) {
    service.montosPorMes = [];
  }
  const targetKey = monthKey || monthKeyFromDate(todayISO());
  const index = service.montosPorMes.findIndex((item) => item.month === targetKey);
  if (index >= 0) {
    service.montosPorMes[index].amount = Number(amount) || 0;
  } else {
    service.montosPorMes.push({ month: targetKey, amount: Number(amount) || 0 });
  }
  if (!service.amount || typeof service.amount !== "object") {
    service.amount = { mode: "variable", fixedValue: Number(service.estimatedAmount || 0), variableHistory: [], estimation: {} };
  }
  if (!Array.isArray(service.amount.variableHistory)) {
    service.amount.variableHistory = [];
  }
  const histIndex = service.amount.variableHistory.findIndex((item) => item.periodKey === targetKey);
  const payload = { periodKey: targetKey, billedAmount: Number(amount) || 0, paidAt: null };
  if (histIndex >= 0) {
    service.amount.variableHistory[histIndex] = { ...service.amount.variableHistory[histIndex], ...payload };
  } else {
    service.amount.variableHistory.push(payload);
  }
}

function getServiceVariableMetrics(service) {
  const amounts = (service.montosPorMes || [])
    .map((item) => Number(item.amount) || 0)
    .filter((amount) => amount > 0);
  if (amounts.length === 0) {
    return { promedio: 0, maximo: 0, minimo: 0 };
  }
  const total = amounts.reduce((sum, value) => sum + value, 0);
  return {
    promedio: total / amounts.length,
    maximo: Math.max(...amounts),
    minimo: Math.min(...amounts)
  };
}

function isTaskDoneToday(task) {
  return task && task.status === "done" && task.dueDate === todayISO();
}

function getTaskTitle(taskId) {
  const template = state.taskTemplates.find((t) => t.id === taskId);
  if (template) return template.title;
  const task = state.tasks.find((t) => t.id === taskId);
  return task ? task.title : "Quehacer";
}

function pad2(value) {
  return String(value).padStart(2, "0");
}

function getActiveRoommateId() {
  if (activeRoommateId && state.users.some((user) => user.id === activeRoommateId)) {
    return activeRoommateId;
  }
  if (state.users.length > 0) {
    activeRoommateId = state.users[0].id;
    return activeRoommateId;
  }
  activeRoommateId = "";
  return "";
}

function getActiveRoommate() {
  const id = getActiveRoommateId();
  return state.users.find((user) => user.id === id) || null;
}

function getActiveProfileId() {
  if (activeProfileId && state.users.some((user) => user.id === activeProfileId)) {
    return activeProfileId;
  }
  const owner = state.users.find((user) => user.role === "Owner");
  if (owner) {
    activeProfileId = owner.id;
    return activeProfileId;
  }
  if (state.users.length > 0) {
    activeProfileId = state.users[0].id;
    return activeProfileId;
  }
  activeProfileId = "";
  return "";
}

function getActiveProfile() {
  const id = getActiveProfileId();
  return state.users.find((user) => user.id === id) || null;
}

function getRolePresets() {
  return [
    "Owner",
    "Roommate",
    "Guest",
    "Family",
    "Partner",
    "Child",
    "Team",
    "Cleaner",
    "Helper"
  ];
}

function getRolePermissions(role) {
  const normalized = String(role || "").trim();
  const all = {
    tasks: { view: true, create: true, edit: true, complete: true },
    finance: { view: true, addExpense: true, addIncome: true, editSharedExpense: true },
    routines: { view: true, create: true, edit: true, complete: true },
    inventory: { view: true, edit: true },
    notes: { view: true, edit: true },
    data: { importExport: true },
    general: { manageRoommates: true }
  };

  if (normalized === "Owner") return all;
  if (normalized === "Roommate") {
    return {
      tasks: { view: true, create: true, edit: true, complete: true },
      finance: { view: true, addExpense: true, addIncome: false, editSharedExpense: false },
      routines: { view: true, create: false, edit: false, complete: true },
      inventory: { view: true, edit: true },
      notes: { view: true, edit: true },
      data: { importExport: false },
      general: { manageRoommates: false }
    };
  }
  if (normalized === "Partner" || normalized === "Family" || normalized === "Team") {
    return {
      tasks: { view: true, create: true, edit: true, complete: true },
      finance: { view: true, addExpense: true, addIncome: true, editSharedExpense: false },
      routines: { view: true, create: true, edit: false, complete: true },
      inventory: { view: true, edit: true },
      notes: { view: true, edit: true },
      data: { importExport: false },
      general: { manageRoommates: false }
    };
  }
  if (normalized === "Child") {
    return {
      tasks: { view: true, create: false, edit: false, complete: true },
      finance: { view: false, addExpense: false, addIncome: false, editSharedExpense: false },
      routines: { view: true, create: false, edit: false, complete: true },
      inventory: { view: true, edit: false },
      notes: { view: true, edit: false },
      data: { importExport: false },
      general: { manageRoommates: false }
    };
  }
  if (normalized === "Cleaner" || normalized === "Helper") {
    return {
      tasks: { view: true, create: false, edit: false, complete: true },
      finance: { view: false, addExpense: false, addIncome: false, editSharedExpense: false },
      routines: { view: true, create: false, edit: false, complete: true },
      inventory: { view: true, edit: false },
      notes: { view: false, edit: false },
      data: { importExport: false },
      general: { manageRoommates: false }
    };
  }
  if (normalized === "Guest") {
    return {
      tasks: { view: true, create: false, edit: false, complete: false },
      finance: { view: false, addExpense: false, addIncome: false, editSharedExpense: false },
      routines: { view: false, create: false, edit: false, complete: false },
      inventory: { view: true, edit: false },
      notes: { view: true, edit: false },
      data: { importExport: false },
      general: { manageRoommates: false }
    };
  }
  return Object.fromEntries(Object.entries(all).map(([domain, actions]) => [domain, Object.fromEntries(Object.keys(actions).map(action => [action, false]))]));
}

function mergePermissions(role, customPermissions) {
  const base = getRolePermissions(role);
  if (!customPermissions || typeof customPermissions !== "object") {
    return base;
  }
  return {
    ...base,
    tasks: { ...base.tasks, ...(customPermissions.tasks || {}) },
    finance: { ...base.finance, ...(customPermissions.finance || {}) },
    routines: { ...base.routines, ...(customPermissions.routines || {}) },
    inventory: { ...base.inventory, ...(customPermissions.inventory || {}) },
    notes: { ...base.notes, ...(customPermissions.notes || {}) },
    data: { ...base.data, ...(customPermissions.data || {}) },
    general: { ...base.general, ...(customPermissions.general || {}) }
  };
}

function getPermissionChecklist(permissions) {
  return [
    { key: "finance_view", label: "Ver finanzas", description: "Permite abrir la vista financiera.", checked: Boolean(permissions.finance?.view) },
    { key: "finance_edit", label: "Editar finanzas", description: "Permite crear/editar gastos, entradas y compartidos.", checked: Boolean(permissions.finance?.addExpense && permissions.finance?.addIncome && permissions.finance?.editSharedExpense) },
    { key: "tasks_view", label: "Ver tareas", description: "Permite ver calendario y agenda.", checked: Boolean(permissions.tasks?.view) },
    { key: "tasks_edit", label: "Editar tareas", description: "Permite crear/editar/completar tareas.", checked: Boolean(permissions.tasks?.create && permissions.tasks?.edit && permissions.tasks?.complete) },
    { key: "inventory_view", label: "Ver inventario/compras", description: "Permite consultar inventario y listas.", checked: Boolean(permissions.inventory?.view) },
    { key: "inventory_edit", label: "Editar inventario/compras", description: "Permite modificar inventario y compras.", checked: Boolean(permissions.inventory?.edit) },
    { key: "notes_view", label: "Ver notas", description: "Permite leer notas.", checked: Boolean(permissions.notes?.view) },
    { key: "notes_edit", label: "Editar notas", description: "Permite crear y editar notas.", checked: Boolean(permissions.notes?.edit) },
    { key: "data_transfer", label: "Exportar/importar datos", description: "Permite usar importacion y exportacion.", checked: Boolean(permissions.data?.importExport) },
    { key: "manage_roommates", label: "Administrar roommates", description: "Permite editar perfiles y permisos.", checked: Boolean(permissions.general?.manageRoommates) }
  ];
}

function buildPermissionsFromChecklist(role, values) {
  const permissions = getRolePermissions(role);
  const map = new Set(values || []);
  permissions.finance.view = map.has("finance_view");
  permissions.finance.addExpense = map.has("finance_edit");
  permissions.finance.addIncome = map.has("finance_edit");
  permissions.finance.editSharedExpense = map.has("finance_edit");
  permissions.tasks.view = map.has("tasks_view");
  permissions.tasks.create = map.has("tasks_edit");
  permissions.tasks.edit = map.has("tasks_edit");
  permissions.tasks.complete = map.has("tasks_edit");
  permissions.routines.view = map.has("tasks_view");
  permissions.routines.create = map.has("tasks_edit");
  permissions.routines.edit = map.has("tasks_edit");
  permissions.routines.complete = map.has("tasks_edit");
  permissions.inventory.view = map.has("inventory_view");
  permissions.inventory.edit = map.has("inventory_edit");
  permissions.notes.view = map.has("notes_view");
  permissions.notes.edit = map.has("notes_edit");
  permissions.data.importExport = map.has("data_transfer");
  permissions.general.manageRoommates = map.has("manage_roommates");
  return permissions;
}

function readPermissionChecklistValues() {
  return qsa("#role-permissions input[data-permission]:checked").map((input) => input.dataset.permission);
}

function getActivePermissions() {
  const profile = getActiveProfile();
  if (!profile) return {};
  return profile.permissions || getRolePermissions(profile.role);
}

function canPerform(permissionPath) {
  if (!securityState.unlocked || !securityState.currentUser) return false;
  const profile = getActiveProfile();
  if (!profile || profile.id !== securityState.currentUser.userId) return false;
  const permissions = getActivePermissions();
  let [moduleKey, actionKey] = String(permissionPath).split(".");
  // Care inherits the existing household task permissions; no expansion for guests.
  if (moduleKey === "care") moduleKey = "tasks";
  return permissions[moduleKey]?.[actionKey] === true;
}

function guardPermission(permissionPath, message) {
  if (!canPerform(permissionPath)) {
    alert(message);
    return false;
  }
  return true;
}

function getMonthLabel(year, month) {
  const months = [
    "enero",
    "febrero",
    "marzo",
    "abril",
    "mayo",
    "junio",
    "julio",
    "agosto",
    "septiembre",
    "octubre",
    "noviembre",
    "diciembre"
  ];
  return `${months[month]} ${year}`;
}

function getTasksForRoommate(roommate) {
  if (!roommate) return [];
  const financeIds = Array.isArray(roommate.financialResponsibilities)
    ? roommate.financialResponsibilities
    : [];
  const taskIds = Array.isArray(roommate.operationalResponsibilities)
    ? roommate.operationalResponsibilities
    : [];

  return state.tasks.filter((task) => {
    if (getTaskAssignees(task).includes(roommate.id)) return true;
    const source = task.source || {};
    if ((source.kind === "financeService" || source.domain === "finance") && financeIds.includes(source.id || source.refId)) return true;
    if (source.kind === "routine" && taskIds.includes(source.id || source.refId)) return true;
    return false;
  });
}

function getTasksForMonth(roommate, year, month) {
  const monthKey = `${year}-${pad2(month + 1)}`;
  return getTasksForRoommate(roommate).filter(
    (task) => getTaskDueDate(task) && getTaskDueDate(task).startsWith(monthKey)
  );
}

function getTasksForDate(roommate, date) {
  return getTasksForRoommate(roommate).filter((task) => getTaskDueDate(task) === date);
}

function setAgendaDate(date) {
  const normalized = date || todayISO();
  agendaState.selectedDate = normalized;
  calendarState.focusDate = normalized;
  const focusDate = new Date(`${normalized}T00:00:00`);
  calendarState.year = focusDate.getFullYear();
  calendarState.month = focusDate.getMonth();
  const agendaInput = qs("#agenda-date");
  if (agendaInput) {
    agendaInput.value = normalized;
  }
  ensureTemplateTasksForDate(normalized);
  renderCalendar();
  renderAgendaDay();
}

function setCalendarPanel(panel) {
  calendarState.panel = ["calendar", "day"].includes(panel) ? panel : "calendar";
  const map = [
    { selector: "#calendar-view-month", panel: "calendar" },
    { selector: "#calendar-view-day", panel: "day" }
  ];
  map.forEach((entry) => {
    const btn = qs(entry.selector);
    if (!btn) return;
    btn.classList.toggle("active", calendarState.panel === entry.panel);
  });
  qsa(".calendar-panel-view[data-calendar-panel]").forEach((view) => {
    view.classList.toggle("active", view.dataset.calendarPanel === calendarState.panel);
  });
}

function getCalendarTaskLabel(task, short) {
  const source = task.source || {};
  let label = task.title || "Tarea";
  if (source.kind === "financeService") {
    label = getServiceName(source.id);
  }
  if (source.kind === "sharedExpense") {
    const expense = state.sharedExpenses.find((item) => item.id === source.id);
    const partLabel = source.part === "part1" ? " (Parte 1)" : source.part === "part2" ? " (Parte 2)" : "";
    label = expense ? `${expense.name}${partLabel}` : `Gasto compartido${partLabel}`;
  }
  if (source.kind === "routine") {
    label = getTaskTitle(source.id);
  }
  if (short) {
    if (source.kind === "sharedExpense") {
      return `Gasto: ${label}`;
    }
    if (task.taskType === "finance") return `Servicio: ${label}`;
    if (task.taskType === "plantsPets") return `Plantas/Mascotas: ${label}`;
    return `Quehacer: ${label}`;
  }
  if (task.description) {
    return `${label} - ${task.description}`;
  }
  return label;
}

function getTaskSourceLabel(task) {
  const source = task.source || {};
  const kind = source.kind || source.refType || "";
  if (source.domain === "finance" || kind === "financeService") return "Finanzas";
  if (kind === "sharedExpense") return "Gasto compartido";
  if (source.domain === "plants" || kind === "plant-care") return "Plantas";
  if (source.domain === "pets" || kind === "pet-care") return "Mascotas";
  if (source.domain === "inventory" || kind === "shopping-item" || kind === "inventory-low-stock") return "Inventario";
  if (kind === "routine") return "Rutina";
  if (kind === "manual") return "Manual";
  return "Otro";
}

function getEventDisplayTitle(event) {
  if (!event) return "Tarea";
  const icon = event.categoryIcon ? `${event.categoryIcon} ` : "";
  return `${icon}${event.title || "Tarea"}`;
}

function normalizeTaskStatus(status) {
  const value = String(status || "").toLowerCase();
  if (!value || value === "pending" || value === "open" || value === "todo") return "todo";
  if (value === "doing" || value === "in-progress" || value === "in_progress") return "doing";
  if (value === "done" || value === "completed" || value === "complete") return "done";
  if (value === "skipped" || value === "omitida" || value === "omitted") return "skipped";
  return "todo";
}

function taskStatusLabel(status) {
  const normalized = normalizeTaskStatus(status);
  if (normalized === "doing") return "En proceso";
  if (normalized === "done") return "Completada";
  if (normalized === "skipped") return "Omitida";
  return "Por hacer";
}

function isTaskDone(task) {
  return normalizeTaskStatus(task?.status) === "done";
}

function isTaskOpen(task) {
  const status = normalizeTaskStatus(task?.status);
  return status === "todo" || status === "doing";
}

function getTaskDueDate(task) {
  if (task?.due?.date) return task.due.date;
  if (task?.start) return isoToDate(task.start);
  return task?.dueDate || "";
}

function getTaskDueTime(task) {
  if (task?.due?.time) return task.due.time;
  if (task?.allDay) return null;
  if (task?.start) return isoToTime(task.start) || null;
  return null;
}

function getTaskStart(task) {
  if (task?.start) return task.start;
  const dueDate = getTaskDueDate(task) || todayISO();
  const dueTime = getTaskDueTime(task);
  return dueTime ? toIsoDateTime(dueDate, dueTime) : normalizeDayStartIso(dueDate);
}

function getTaskEnd(task) {
  if (task?.end) return task.end;
  const start = getTaskStart(task);
  if (task?.allDay || task?.due?.allDay) {
    return normalizeDayEndIso(isoToDate(start));
  }
  const durationMin = Number(task?.durationMin || 30) || 30;
  return new Date(new Date(start).getTime() + durationMin * 60000).toISOString();
}

function getTaskAssignees(task) {
  if (Array.isArray(task?.relatedUsers)) return task.relatedUsers.filter(Boolean);
  if (Array.isArray(task?.assignees)) return task.assignees.filter(Boolean);
  if (task?.assignedToRoommateId) return [task.assignedToRoommateId];
  return [];
}

function canViewNote(note) {
  if (!note || !canPerform("notes.view")) return false;
  if ((note.visibility || "homie") === "homie") return true;
  const id = securityState.currentUser?.userId;
  const role = normalizeRole(securityState.currentUser?.role || "");
  if (note.createdBy === id || (note.linkedProfiles || []).includes(id)) return true;
  if ((note.linkedRoles || []).map(normalizeRole).includes(role)) return true;
  // Legacy private notes without an author remain recoverable by the administrator.
  return !note.createdBy && isOwnerSession();
}

function normalizeTaskSourceModule(taskOrSource) {
  const source = taskOrSource?.source || taskOrSource || {};
  const domain = source.domain || "";
  const kind = source.kind || source.refType || "";
  if (domain === "plants") return "plant";
  if (domain === "pets") return "pet";
  if (domain === "inventory" && kind === "shopping-item") return "shopping";
  if (domain) return domain;
  if (kind === "routine") return "responsibility";
  return kind === "manual" || !kind ? "manual" : kind;
}

function registerContributionFromTask(task) {
  if (!task || normalizeTaskStatus(task.status) !== "done") return;
  const sourceModule = task.sourceModule || normalizeTaskSourceModule(task);
  if (sourceModule !== "finance") return;

  const financeDetails = task.detailsByOrigin?.finance || {};
  const refType = task.sourceAction || task.source?.refType || task.source?.kind || "";
  const isServiceContribution = refType === "recurringExpenseContribution" || financeDetails.kind === "contribution";
  const isSharedExpense = task.source?.kind === "sharedExpense" || refType === "sharedExpense";
  if (!isServiceContribution && !isSharedExpense) return;

  const targetType = isSharedExpense ? "gastoCompartido" : "servicio";
  const targetId = isSharedExpense
    ? (task.source?.id || task.source?.refId || "")
    : (financeDetails.expenseId || task.linkedFinanceMovementId || task.source?.refId || task.source?.id || "");
  const roommateId = financeDetails.roommateId || task.source?.roommateId || getTaskAssignees(task)[0] || "";
  const amount = Number(financeDetails.targetAmount || task.payment?.amount || 0);
  const date = getTaskDueDate(task) || todayISO();
  if (!targetId || !roommateId || amount <= 0) return;

  const monthKey = monthKeyFromDate(date);
  const alreadyLinked = getAbonos().some((abono) => abono.taskId === task.id);
  if (alreadyLinked) return;
  const paidThisMonth = getAbonos()
    .filter((abono) =>
      abono.targetType === targetType &&
      abono.targetId === targetId &&
      abono.roommateId === roommateId &&
      monthKeyFromDate(abono.fecha) === monthKey
    )
    .reduce((sum, abono) => sum + Number(abono.monto || 0), 0);
  const amountToRegister = Math.max(0, amount - paidThisMonth);
  if (amountToRegister <= 0.01) return;

  const abono = {
    id: generateId("abono"),
    targetType,
    targetId,
    roommateId,
    monto: amountToRegister,
    fecha: date,
    nota: `Registrado al completar tarea: ${task.title}`,
    taskId: task.id
  };
  getAbonos().push(abono);
  addAuditLog("ADD_ABONO", "abono", abono.id, `Abono automático por tarea completada: ${formatAmount(amountToRegister)}.`);
}

function setTaskStatus(task, status, occurrenceDate) {
  if (task?.recurrence?.enabled) {
    const date = occurrenceDate || getTaskDueDate(task);
    task.occurrenceStates ||= {};
    task.occurrenceStates[date] = {status:normalizeTaskStatus(status), completedAt:status === "done" ? nowISO() : null};
    task.updatedAt = nowISO();
    recurrenceCache.clear();
    if (date !== getTaskDueDate(task)) return;
  }
  if (!task) return;
  const nextStatus = normalizeTaskStatus(status);
  task.status = nextStatus;
  task.completed = nextStatus === "done";
  task.completedAt = nextStatus === "done" ? (task.completedAt || nowISO()) : null;
  task.updatedAt = nowISO();
  if (nextStatus === "done") {
    registerContributionFromTask(task);
  }
}

function getCurrentHomieId() {
  return securityState.envelope?.houseId || "homie-local";
}

function normalizeTask(task) {
  const createdAt = task.createdAt || nowISO();
  const inputSource = task.source && typeof task.source === "object" ? task.source : {};
  const detailsByOrigin = task.detailsByOrigin && typeof task.detailsByOrigin === "object" ? task.detailsByOrigin : {};
  const source = {
    ...inputSource,
    domain: inputSource.domain || null,
    refId: inputSource.refId || inputSource.id || null,
    refType: inputSource.refType || inputSource.kind || null,
    kind: inputSource.kind || inputSource.refType || "manual",
    id: inputSource.id || inputSource.refId || ""
  };
  const dueDate = task.dueDate || task.due?.date || isoToDate(task.start) || "";
  const dueTime = task.due?.time || isoToTime(task.start) || null;
  const allDay = typeof task.allDay === "boolean"
    ? task.allDay
    : (task.due?.allDay !== false ? !dueTime : Boolean(task.due?.allDay));
  const start = task.start
    || (allDay ? normalizeDayStartIso(dueDate || todayISO()) : toIsoDateTime(dueDate || todayISO(), dueTime || "09:00"));
  const fallbackEnd = allDay
    ? normalizeDayEndIso(isoToDate(start))
    : new Date(new Date(start).getTime() + (Number(task.durationMin || 30) || 30) * 60000).toISOString();
  const end = ensureEndAfterStart(start, task.end || fallbackEnd);
  const assignees = Array.isArray(task.assignees)
    ? Array.from(new Set(task.assignees.filter(Boolean)))
    : (Array.isArray(task.relatedUsers)
      ? Array.from(new Set(task.relatedUsers.filter(Boolean)))
      : (task.assignedToRoommateId ? [task.assignedToRoommateId] : []));
  const recurrenceEvent = normalizeTaskEventRecurrence(task.recurrence, { ...task, dueDate, due: { date: dueDate } });
  if (source.domain || ["routine", "responsibility"].includes(source.kind)) recurrenceEvent.enabled = false;
  const recurrence = recurrenceToLegacy(recurrenceEvent);
  const normalizedStatus = normalizeTaskStatus(task.status);
  const normalizedCategory = task.category || (source.domain ? "derived" : "operational");
  const sourceModule = task.sourceModule || normalizeTaskSourceModule(source);
  const sourceId = task.sourceId || source.refId || source.id || "";
  const sourceAction = task.sourceAction || source.refType || source.kind || "manual";
  const origin = task.origin
    || (source.domain === "finance" ? "finance"
      : source.domain === "plants" ? "plants"
        : source.domain === "pets" ? "pets"
          : source.domain === "inventory" ? "inventory"
            : (normalizedCategory === "operational" ? "operational" : "custom"));
  const categoryId = task.categoryId || null;
  const categoryIcon = task.categoryIcon || null;
  const completed = typeof task.completed === "boolean" ? task.completed : normalizedStatus === "done";
  const completedAt = completed ? (task.completedAt || (normalizedStatus === "done" ? nowISO() : null)) : null;
  const derivedKey = task.derivedKey || "";
  const normalized = {
    ...task,
    occurrenceStates: task.occurrenceStates && typeof task.occurrenceStates === "object" ? task.occurrenceStates : {},
    occurrenceOverrides: task.occurrenceOverrides && typeof task.occurrenceOverrides === "object" ? task.occurrenceOverrides : {},
    id: task.id || generateId("task"),
    homieId: task.homieId || getCurrentHomieId(),
    title: task.title || "Tarea",
    allDay,
    start,
    end,
    recurrence: recurrenceEvent,
    relatedUsers: assignees,
    assignedRoles: Array.isArray(task.assignedRoles) ? task.assignedRoles.map(normalizeRole).filter(Boolean) : [],
    projectId: task.projectId || task.project?.id || "",
    completed,
    completedAt,
    categoryId,
    categoryIcon,
    origin,
    notes: task.notes || task.description || "",
    description: task.description || task.notes || "",
    visibility: task.visibility || "homie",
    status: normalizedStatus,
    priority: task.priority || null,
    detailsByOrigin,
    category: normalizedCategory,
    source,
    sourceModule,
    sourceId,
    sourceAction,
    linkedFinanceMovementId: task.linkedFinanceMovementId || (sourceModule === "finance" ? sourceId : ""),
    linkedBudgetId: task.linkedBudgetId || task.detailsByOrigin?.finance?.budgetId || "",
    linkedInventoryItemId: task.linkedInventoryItemId || (sourceModule === "inventory" || sourceModule === "shopping" ? sourceId : ""),
    linkedPetId: task.linkedPetId || (sourceModule === "pet" ? sourceId : ""),
    linkedPlantId: task.linkedPlantId || (sourceModule === "plant" ? sourceId : ""),
    linkedProjectId: task.linkedProjectId || task.projectId || (sourceModule === "project" ? sourceId : ""),
    payment: task.payment && typeof task.payment === "object"
      ? {
        isPaymentTask: Boolean(task.payment.isPaymentTask),
        amount: Number(task.payment.amount || 0) || undefined,
        currency: task.payment.currency || state.household?.currency || "CRC",
        paid: Boolean(task.payment.paid),
        paidAt: task.payment.paidAt || null,
        relatedProfiles: Array.isArray(task.payment.relatedProfiles) ? task.payment.relatedProfiles : []
      }
      : null,
    derivedKey,
    taskType: task.taskType || (source.domain === "finance" ? "finance" : (source.domain ? "derived" : "custom")),
    assignedToRoommateId: assignees[0] || "",
    createdAt,
    updatedAt: task.updatedAt || createdAt
  };
  normalizeAllDay(normalized);
  const checked = validateEvent(normalized);
  if (!checked.valid) {
    normalized.end = ensureEndAfterStart(normalized.start, normalized.end);
  }
  normalized.durationMin = Math.max(
    1,
    Math.round((new Date(normalized.end).getTime() - new Date(normalized.start).getTime()) / 60000)
  );
  normalized.assignees = [...normalized.relatedUsers];
  normalized.due = {
    date: isoToDate(normalized.start),
    time: normalized.allDay ? null : (isoToTime(normalized.start) || null),
    allDay: normalized.allDay
  };
  normalized.dueDate = normalized.due.date;
  normalized.recurrenceLegacy = recurrence.rule;
  return normalized;
}

function normalizeTemplate(template) {
  const createdAt = template.createdAt || nowISO();
  return {
    id: template.id || generateId("tpl"),
    title: template.title || "Tarea",
    description: template.description || "",
    frequency: template.frequency || "",
    customDays: Array.isArray(template.customDays) ? template.customDays : [],
    customInterval: Number(template.customInterval || 0) || 0,
    assignedToRoommateId: template.assignedToRoommateId || template.assignedTo || "",
    assignees: Array.isArray(template.assignees) ? template.assignees.filter(Boolean) : (template.assignedToRoommateId || template.assignedTo ? [template.assignedToRoommateId || template.assignedTo] : []),
    assignedRoles: Array.isArray(template.assignedRoles) ? template.assignedRoles.map(normalizeRole).filter(Boolean) : [],
    categoryId: template.categoryId || "",
    visibility: template.visibility || "homie",
    active: template.active !== false,
    anchorDate: template.anchorDate || createdAt.slice(0, 10),
    createdAt,
    updatedAt: template.updatedAt || createdAt
  };
}

function normalizeProject(project) {
  const createdAt = project.createdAt || nowISO();
  return {
    id: project.id || generateId("project"),
    title: project.title || project.name || "Proyecto",
    description: project.description || project.notes || "",
    status: normalizeTaskStatus(project.status || "todo"),
    priority: project.priority || null,
    assignees: Array.isArray(project.assignees) ? Array.from(new Set(project.assignees.filter(Boolean))) : [],
    assignedRoles: Array.isArray(project.assignedRoles) ? project.assignedRoles.map(normalizeRole).filter(Boolean) : [],
    startDate: project.startDate || project.start || todayISO(),
    dueDate: project.dueDate || project.due || "",
    categoryId: project.categoryId || "",
    visibility: project.visibility || "homie",
    subtasks: Array.isArray(project.subtasks) ? Array.from(new Set(project.subtasks.filter(Boolean))) : [],
    autoComplete: project.autoComplete !== false,
    progress: Number(project.progress || 0),
    createdAt,
    updatedAt: project.updatedAt || createdAt
  };
}

function normalizeResponsibility(responsibility) {
  const createdAt = responsibility.createdAt || nowISO();
  return {
    id: responsibility.id || generateId("resp"),
    title: responsibility.title || "Responsabilidad",
    description: responsibility.description || responsibility.notes || "",
    frequency: responsibility.frequency || "weekly",
    customDays: Array.isArray(responsibility.customDays) ? responsibility.customDays : [],
    customInterval: Number(responsibility.customInterval || 0) || 0,
    assignees: Array.isArray(responsibility.assignees) ? Array.from(new Set(responsibility.assignees.filter(Boolean))) : [],
    assignedRoles: Array.isArray(responsibility.assignedRoles) ? responsibility.assignedRoles.map(normalizeRole).filter(Boolean) : [],
    categoryId: responsibility.categoryId || "",
    visibility: responsibility.visibility || "homie",
    active: responsibility.active !== false,
    anchorDate: responsibility.anchorDate || createdAt.slice(0, 10),
    createdAt,
    updatedAt: responsibility.updatedAt || createdAt
  };
}

function normalizeInventoryItem(item) {
  return {
    ...item,
    id: item.id || generateId("i"),
    name: item.name || "Producto",
    category: item.category || "",
    quantity: Number(item.quantity || 0),
    unit: item.unit || "",
    minQuantity: Number(item.minQuantity || item.minimumQuantity || 0),
    reserveQuantity: Number(item.reserveQuantity || item.idealQuantity || 0),
    lastPurchasePrice: Number(item.lastPurchasePrice || 0),
    estimatedCurrentPrice: Number(item.estimatedCurrentPrice || item.lastPurchasePrice || 0),
    lastPurchaseDate: item.lastPurchaseDate || "",
    preferredStore: item.preferredStore || "",
    notes: item.notes || ""
  };
}

function normalizeShoppingList(list) {
  return {
    id: list.id || generateId("sl"),
    name: list.name || "Lista",
    items: Array.isArray(list.items)
      ? list.items.map((item) => ({
        ...item,
        id: item.id || generateId("sl-item"),
        name: item.name || "Producto",
        quantity: Number(item.quantity || 0),
        unit: item.unit || "",
        estimatedPrice: Number(item.estimatedPrice || 0),
        linkedInventoryId: item.linkedInventoryId || item.inventoryId || "",
        linkedBudgetId: item.linkedBudgetId || "",
        done: Boolean(item.done)
      }))
      : []
  };
}

function normalizeService(service) {
  const dueDay = Number(service.dueDay);
  const normalizedDueDay = Number.isFinite(dueDay) && dueDay > 0 ? Math.floor(dueDay) : "";
  const tipoMonto = service.tipoMonto === "variable" || service.amountType === "variable" ? "variable" : "fixed";
  const montosPorMes = Array.isArray(service.montosPorMes)
    ? service.montosPorMes
    : (Array.isArray(service.monthlyAmounts)
      ? service.monthlyAmounts.map((item) => ({
        month: item.month || monthKeyFromDate(todayISO()),
        amount: Number(item.amount) || 0
      }))
      : []);
  return {
    ...service,
    description: service.description || service.notes || "",
    scope: service.scope === "personal" ? "personal" : "household",
    estimatedAmount: Number(service.estimatedAmount) || 0,
    dueDay: normalizedDueDay,
    recurrence: service.recurrence || "monthly",
    tipoMonto,
    montosPorMes,
    category: service.category || "Servicios",
    esCompartido: Boolean(service.esCompartido),
    reglaDivision: service.reglaDivision || service.splitType || "payer-only",
    participants: Array.isArray(service.participants) ? service.participants : [],
    amount: service.amount && typeof service.amount === "object"
      ? {
        mode: service.amount.mode === "variable" ? "variable" : "fixed",
        fixedValue: Number(service.amount.fixedValue || service.estimatedAmount || 0),
        variableHistory: Array.isArray(service.amount.variableHistory) ? service.amount.variableHistory : [],
        estimation: service.amount.estimation && typeof service.amount.estimation === "object"
          ? service.amount.estimation
          : {}
      }
      : {
        mode: tipoMonto === "variable" ? "variable" : "fixed",
        fixedValue: Number(service.estimatedAmount || 0),
        variableHistory: montosPorMes.map((item) => ({ periodKey: item.month, billedAmount: Number(item.amount || 0), paidAt: null })),
        estimation: {}
      },
    isRecurring: service.isRecurring !== undefined ? Boolean(service.isRecurring) : (service.frecuenciaGasto || "recurrente") === "recurrente",
    dueRule: service.dueRule || { dayOfMonth: normalizedDueDay || null },
    split: service.split && typeof service.split === "object"
      ? service.split
      : {
        type: service.reglaDivision === "percentage"
          ? "percentage"
          : service.reglaDivision === "fixed"
            ? "fixedAmounts"
            : (service.esCompartido ? "equal" : "onlyResponsible"),
        participants: (Array.isArray(service.participants) ? service.participants : []).map((participant) => ({
          userId: participant.userId || participant.roommateId || participant.id || "",
          enabled: participant.enabled !== false,
          percentage: Number(participant.percentage || participant.porcentaje || 0) || 0,
          amount: Number(participant.amount || participant.monto || 0) || 0
        }))
      },
    fragmentation: service.fragmentation && typeof service.fragmentation === "object"
      ? service.fragmentation
      : {
        enabled: false,
        plan: "single",
        parts: []
      },
    contributionPlan: service.contributionPlan && typeof service.contributionPlan === "object"
      ? {
        enabled: Boolean(service.contributionPlan.enabled),
        frequency: service.contributionPlan.frequency || "biweekly"
      }
      : {
        enabled: Boolean(service.fragmentation?.enabled),
        frequency: service.fragmentation?.plan && service.fragmentation.plan !== "single" ? service.fragmentation.plan : "biweekly"
      },
    paymentStatus: service.paymentStatus && typeof service.paymentStatus === "object"
      ? service.paymentStatus
      : { paid: false, paidAt: null, perUserStatus: [] }
  };
}

function normalizeTaskCategory(category) {
  if (!category || typeof category !== "object") {
    return null;
  }
  const name = String(category.name || "").trim();
  if (!name) return null;
  const icon = String(category.icon || suggestCategoryIcon(name) || "🏷️");
  return {
    id: category.id || generateId("tc"),
    name,
    icon,
    color: category.color || "",
    createdAt: category.createdAt || nowISO()
  };
}

function normalizeState(input) {
  const normalized = deepClone(defaultState);
  normalized.household = typeof input.household === "object" && input.household
    ? { ...normalized.household, ...input.household }
    : normalized.household;
  normalized.schemaVersion = Math.max(Number(input.schemaVersion || 0), defaultState.schemaVersion);
  normalized.household.schemaVersion = normalized.schemaVersion;
  normalized.users = Array.isArray(input.users) ? input.users : [];
  normalized.services = Array.isArray(input.services) ? input.services.map(normalizeService) : [];
  const sourceAbonos = Array.isArray(input.abonos) ? input.abonos : [];
  const legacyPayments = Array.isArray(input.payments)
    ? input.payments
    : (Array.isArray(input.pagos) ? input.pagos : []);
  const legacySharedContrib = Array.isArray(input.sharedExpenseContributions) ? input.sharedExpenseContributions : [];
  normalized.abonos = [
    ...sourceAbonos.map((item) => ({
      ...item,
      id: item.id || generateId("abono"),
      targetType: item.targetType || "servicio",
      targetId: item.targetId || "",
      roommateId: item.roommateId || "",
      monto: Number(item.monto || item.amount || 0),
      fecha: item.fecha || item.date || todayISO(),
      nota: item.nota || item.note || ""
    })),
    ...legacyPayments.map((item) => ({
      id: item.id || generateId("abono"),
      targetType: "servicio",
      targetId: item.serviceId || "",
      roommateId: item.paidBy || "",
      monto: Number(item.amount || 0),
      fecha: item.date || todayISO(),
      nota: ""
    })),
    ...legacySharedContrib.map((item) => ({
      id: item.id || generateId("abono"),
      targetType: "gastoCompartido",
      targetId: item.expenseId || "",
      roommateId: item.roommateId || "",
      monto: Number(item.amount || 0),
      fecha: item.date || todayISO(),
      nota: ""
    }))
  ];
  normalized.payments = [];
  normalized.tasks = Array.isArray(input.tasks) ? input.tasks.map(task => normalizeTask(recoverTaskSourceV2(task, input.sharedExpenses || []))) : [];
  normalized.projects = Array.isArray(input.projects) ? input.projects.map(normalizeProject) : [];
  normalized.responsibilities = Array.isArray(input.responsibilities) ? input.responsibilities.map(normalizeResponsibility) : [];
  if (Array.isArray(input.tasks) && input.tasks.length > 0) {
    const migratedCount = input.tasks.filter((task) => !(task && task.start && task.end && task.recurrence && task.status)).length;
    if (migratedCount > 0) {
      console.info(`[Hom.ie] Migración tasks[] completada. Total: ${input.tasks.length}, convertidas best-effort: ${migratedCount}`);
    }
  }
  normalized.taskTemplates = Array.isArray(input.taskTemplates) ? input.taskTemplates.map(normalizeTemplate) : [];
  normalized.routines = Array.isArray(input.routines) ? input.routines : [];
  normalized.budgets = Array.isArray(input.budgets)
    ? input.budgets.map(normalizeBudget)
    : [];
  normalized.expenses = Array.isArray(input.expenses)
    ? input.expenses.map((item) => ({ ...item, scope: item.scope || "household", ownerId: item.ownerId || "" }))
    : [];
  const mappedFromServices = normalized.services.map((item) => ({
    id: item.id || generateId("gasto"),
    sourceKind: "servicio",
    name: item.name || "Gasto",
    amount: Number(item.estimatedAmount || 0),
    dueDay: item.dueDay || "",
    recurrence: item.recurrence || "monthly",
    isService: true,
    isRecurrente: true,
    isShared: Boolean(item.esCompartido),
    amountType: item.tipoMonto || "fixed",
    date: item.expenseDate || "",
    payerId: item.payerId || "",
    participants: Array.isArray(item.participants) ? item.participants : [],
    category: item.category || "Servicios"
  }));
  const mappedFromExpenses = normalized.expenses.map((item) => ({
    id: item.id || generateId("gasto"),
    sourceKind: "expense",
    name: item.category || "Gasto",
    amount: Number(item.amount || 0),
    dueDay: "",
    recurrence: "none",
    isService: false,
    isRecurrente: false,
    isShared: false,
    amountType: "fixed",
    date: item.date || "",
    payerId: item.ownerId || "",
    participants: []
  }));
  const mappedFromShared = (Array.isArray(input.sharedExpenses) ? input.sharedExpenses : []).map((item) => ({
    id: item.id || generateId("gasto"),
    sourceKind: "shared",
    name: item.name || "Gasto compartido",
    amount: Number(item.totalAmount || 0),
    dueDay: item.schedule && item.schedule.dueDay ? item.schedule.dueDay : "",
    recurrence: "monthly",
    isService: false,
    isRecurrente: true,
    isShared: true,
    amountType: "fixed",
    date: "",
    payerId: item.ownerId || "",
    participants: []
  }));
  normalized.gastos = Array.isArray(input.gastos)
    ? input.gastos.map((item) => ({ ...item }))
    : [...mappedFromServices, ...mappedFromExpenses, ...mappedFromShared];
  const entriesSource = Array.isArray(input.entries)
    ? input.entries
    : (Array.isArray(input.entradas)
      ? input.entradas
      : (Array.isArray(input.incomes) ? input.incomes : (Array.isArray(input.ingresos) ? input.ingresos : [])));
  normalized.entries = entriesSource
    .map((item) => ({ ...item, scope: item.scope || "household", ownerId: item.ownerId || "", showInCalendar: item.showInCalendar !== false }));
  normalized.incomes = [];
  normalized.incomes = Array.isArray(input.incomes)
    ? input.incomes.map((item) => ({ ...item, scope: item.scope || "household", ownerId: item.ownerId || "", showInCalendar: item.showInCalendar !== false }))
    : [];
  normalized.savingsGoals = Array.isArray(input.savingsGoals) ? input.savingsGoals : [];
  normalized.sharedExpenses = Array.isArray(input.sharedExpenses) ? input.sharedExpenses : [];
  normalized.sharedExpenseContributions = [];
  normalized.financialMovements = Array.isArray(input.financialMovements) ? input.financialMovements : [];
  normalized.reminders = Array.isArray(input.reminders) ? input.reminders : [];
  normalized.inventory = Array.isArray(input.inventory) ? input.inventory.map(normalizeInventoryItem) : [];
  normalized.shoppingLists = Array.isArray(input.shoppingLists) && input.shoppingLists.length > 0
    ? input.shoppingLists.map(normalizeShoppingList)
    : deepClone(defaultState.shoppingLists);
  normalized.plants = Array.isArray(input.plants) ? input.plants : [];
  normalized.pets = Array.isArray(input.pets) ? input.pets : [];
  normalized.notes = Array.isArray(input.notes)
    ? input.notes.map((note) => ({
      ...note,
      pinned: Boolean(note.pinned),
      visibility: note.visibility || "homie",
      linkedEntity: note.linkedEntity && typeof note.linkedEntity === "object" ? note.linkedEntity : null,
      linkedProfiles: Array.isArray(note.linkedProfiles) ? note.linkedProfiles : [],
      linkedRoles: Array.isArray(note.linkedRoles) ? note.linkedRoles.map(normalizeRole).filter(Boolean) : [],
      createdAt: note.createdAt || nowISO(),
      updatedAt: note.updatedAt || note.createdAt || nowISO()
    }))
    : [];
  normalized.auditLog = Array.isArray(input.auditLog)
    ? input.auditLog.map((entry) => ({
      id: entry.id || generateId("audit"),
      ts: entry.ts || nowISO(),
      actorUserId: entry.actorUserId || "",
      actorRole: entry.actorRole || "unknown",
      action: entry.action || "UNKNOWN",
      entityType: entry.entityType || "system",
      entityId: entry.entityId || "",
      summary: entry.summary || ""
    }))
    : [];
  normalized.categories = Array.isArray(input.categories) && input.categories.length > 0
    ? Array.from(new Set(input.categories.map((item) => String(item || "").trim()).filter(Boolean)))
    : deepClone(defaultState.categories);
  const taskCategoriesSource = Array.isArray(input.taskCategories)
    ? input.taskCategories
    : deepClone(defaultState.taskCategories);
  normalized.taskCategories = taskCategoriesSource
    .map(normalizeTaskCategory)
    .filter(Boolean);
  if (normalized.taskCategories.length === 0) {
    normalized.taskCategories = deepClone(defaultState.taskCategories).map((item) => ({
      ...item,
      createdAt: item.createdAt || nowISO()
    }));
  }
  normalized.dataSource = input.dataSource && typeof input.dataSource === "object"
    ? { ...normalized.dataSource, ...input.dataSource }
    : normalized.dataSource;
  normalized.activeProfileId = input.activeProfileId || "";

  normalized.users = normalized.users.map((user) => ({
    ...user,
    role: user.role || "Roommate",
    permissions: mergePermissions(user.role, user.permissions),
    financialResponsibilities: Array.isArray(user.financialResponsibilities) ? user.financialResponsibilities : [],
    operationalResponsibilities: Array.isArray(user.operationalResponsibilities) ? user.operationalResponsibilities : [],
    responsibilityNotes: user.responsibilityNotes || ""
  }));

  return normalized;
}

function migrateState(jsonData) {
  const version = Number(jsonData.schemaVersion) || 1;
  if (version >= 2) {
    return normalizeState(jsonData);
  }

  const migrated = deepClone(defaultState);
  migrated.household = typeof jsonData.household === "object" && jsonData.household
    ? { ...migrated.household, ...jsonData.household }
    : migrated.household;
  migrated.users = Array.isArray(jsonData.users) ? jsonData.users : [];
  migrated.services = Array.isArray(jsonData.services) ? jsonData.services.map(normalizeService) : [];
  migrated.projects = Array.isArray(jsonData.projects) ? jsonData.projects.map(normalizeProject) : [];
  migrated.responsibilities = Array.isArray(jsonData.responsibilities) ? jsonData.responsibilities.map(normalizeResponsibility) : [];
  migrated.abonos = [];
  migrated.payments = Array.isArray(jsonData.payments) ? jsonData.payments : [];
  migrated.inventory = Array.isArray(jsonData.inventory) ? jsonData.inventory.map(normalizeInventoryItem) : [];
  migrated.entries = Array.isArray(jsonData.entries) ? jsonData.entries : [];
  migrated.incomes = Array.isArray(jsonData.incomes) ? jsonData.incomes : [];
  migrated.shoppingLists = Array.isArray(jsonData.shoppingLists) && jsonData.shoppingLists.length > 0
    ? jsonData.shoppingLists.map(normalizeShoppingList)
    : deepClone(defaultState.shoppingLists);
  migrated.plants = Array.isArray(jsonData.plants) ? jsonData.plants : [];
  migrated.pets = Array.isArray(jsonData.pets) ? jsonData.pets : [];
  migrated.notes = Array.isArray(jsonData.notes) ? jsonData.notes : [];
  migrated.auditLog = Array.isArray(jsonData.auditLog) ? jsonData.auditLog : [];
  migrated.categories = Array.isArray(jsonData.categories) ? jsonData.categories : deepClone(defaultState.categories);
  migrated.activeProfileId = jsonData.activeProfileId || "";

  const oldTasks = Array.isArray(jsonData.tasks) ? jsonData.tasks : [];
  oldTasks.forEach((oldTask) => {
    const template = normalizeTemplate({
      id: oldTask.id ? `tpl-${oldTask.id}` : undefined,
      title: oldTask.title,
      description: oldTask.description || "",
      frequency: oldTask.frequency || "",
      assignedToRoommateId: oldTask.assignedTo || "",
      active: oldTask.active !== false,
      createdAt: oldTask.createdAt
    });
    migrated.taskTemplates.push(template);

    const dueDate = oldTask.doneAt || todayISO();
    const status = oldTask.doneAt ? "done" : "todo";
    migrated.tasks.push(normalizeTask({
      id: oldTask.id ? `task-${oldTask.id}` : undefined,
      title: oldTask.title || "Tarea",
      description: oldTask.description || "",
      taskType: "house",
      source: { kind: "routine", id: template.id },
      assignedToRoommateId: oldTask.assignedTo || "",
      dueDate,
      recurrence: template.frequency || "none",
      status
    }));
  });

  const oldAssignments = Array.isArray(jsonData.calendarAssignments) ? jsonData.calendarAssignments : [];
  const legacyServiceName = (serviceId) => {
    const service = migrated.services.find((item) => item.id === serviceId);
    return service ? service.name : "Servicio";
  };
  const legacyTaskTitle = (taskId) => {
    const task = oldTasks.find((item) => item.id === taskId);
    return task ? task.title : "Quehacer";
  };
  oldAssignments.forEach((assignment) => {
    const isFinance = assignment.type === "service" || assignment.serviceId;
    migrated.tasks.push(normalizeTask({
      id: assignment.id,
      title: isFinance ? `Aporte: ${legacyServiceName(assignment.serviceId)}` : legacyTaskTitle(assignment.taskId),
      description: assignment.note || "",
      taskType: isFinance ? "finance" : "house",
      source: isFinance
        ? { kind: "financeService", id: assignment.serviceId }
        : { kind: "routine", id: assignment.taskId },
      assignedToRoommateId: assignment.userId || "",
      dueDate: assignment.date || "",
      recurrence: "none",
      status: "todo"
    }));
  });

  return normalizeState(migrated);
}

function migrateHomie(oldHomie) {
  return migrateState(oldHomie || {});
}

function getMergeKey(item) {
  if (!item || typeof item !== "object") return "";
  if (item.id) return `id:${item.id}`;
  if (item.name) return `name:${normalizeNameKey(item.name)}`;
  if (item.title) return `name:${normalizeNameKey(item.title)}`;
  return "";
}

function mergeArray(existing, incoming) {
  const merged = [];
  const indexByKey = new Map();
  [...(existing || []), ...(incoming || [])].forEach((item) => {
    const key = getMergeKey(item);
    if (key) {
      if (indexByKey.has(key)) {
        merged[indexByKey.get(key)] = { ...merged[indexByKey.get(key)], ...item };
      } else {
        indexByKey.set(key, merged.length);
        merged.push(deepClone(item));
      }
      return;
    }
    merged.push(deepClone(item));
  });
  return merged;
}

function mergeShoppingLists(existingLists, incomingLists) {
  const base = Array.isArray(existingLists) ? deepClone(existingLists) : [];
  const incoming = Array.isArray(incomingLists) ? incomingLists : [];
  incoming.forEach((list) => {
    const targetIndex = base.findIndex(
      (item) => (list.id && item.id === list.id)
        || normalizeNameKey(item.name) === normalizeNameKey(list.name)
    );
    if (targetIndex < 0) {
      base.push(deepClone(list));
      return;
    }
    const mergedList = { ...base[targetIndex], ...list };
    mergedList.items = mergeArray(base[targetIndex].items || [], list.items || []);
    base[targetIndex] = mergedList;
  });
  return base.length > 0 ? base : deepClone(defaultState.shoppingLists);
}

function mergeStates(currentState, importedState) {
  const base = normalizeState(currentState || {});
  const incoming = normalizeState(importedState || {});
  const merged = normalizeState({
    ...base,
    ...incoming,
    household: { ...base.household, ...incoming.household },
    dataSource: { ...base.dataSource, ...incoming.dataSource },
    users: mergeArray(base.users, incoming.users),
    services: mergeArray(base.services, incoming.services),
    abonos: mergeArray(base.abonos, incoming.abonos),
    payments: [],
    tasks: mergeArray(base.tasks, incoming.tasks),
    projects: mergeArray(base.projects, incoming.projects),
    responsibilities: mergeArray(base.responsibilities, incoming.responsibilities),
    taskTemplates: mergeArray(base.taskTemplates, incoming.taskTemplates),
    routines: mergeArray(base.routines, incoming.routines),
    budgets: mergeArray(base.budgets, incoming.budgets),
    expenses: mergeArray(base.expenses, incoming.expenses),
    gastos: mergeArray(base.gastos, incoming.gastos),
    entries: mergeArray(base.entries, incoming.entries),
    incomes: mergeArray(base.incomes, incoming.incomes),
    savingsGoals: mergeArray(base.savingsGoals, incoming.savingsGoals),
    sharedExpenses: mergeArray(base.sharedExpenses, incoming.sharedExpenses),
    sharedExpenseContributions: [],
    financialMovements: mergeArray(base.financialMovements, incoming.financialMovements),
    reminders: mergeArray(base.reminders, incoming.reminders),
    inventory: mergeArray(base.inventory, incoming.inventory),
    shoppingLists: mergeShoppingLists(base.shoppingLists, incoming.shoppingLists),
    plants: mergeArray(base.plants, incoming.plants),
    pets: mergeArray(base.pets, incoming.pets),
    notes: mergeArray(base.notes, incoming.notes)
  });
  merged.auditLog = mergeArray(base.auditLog, incoming.auditLog);
  merged.categories = Array.from(new Set([...(base.categories || []), ...(incoming.categories || [])].filter(Boolean)));
  merged.taskCategories = mergeArray(base.taskCategories || [], incoming.taskCategories || [])
    .map(normalizeTaskCategory)
    .filter(Boolean);
  merged.activeProfileId = incoming.activeProfileId || base.activeProfileId || "";
  merged.entries = mergeArray(merged.entries, merged.incomes);
  merged.incomes = [];
  return merged;
}

function createTask(taskData) {
  const task = normalizeTask(taskData);
  state.tasks.push(task);
  return task;
}

function getUserIdsForRoles(roles) {
  const normalizedRoles = Array.isArray(roles) ? roles.map(normalizeRole).filter(Boolean) : [];
  if (normalizedRoles.length === 0) return [];
  return state.users
    .filter((user) => normalizedRoles.includes(normalizeRole(user.role)))
    .map((user) => user.id);
}

function getResponsibilityAssignees(responsibility) {
  return Array.from(new Set([
    ...(Array.isArray(responsibility.assignees) ? responsibility.assignees : []),
    ...getUserIdsForRoles(responsibility.assignedRoles)
  ].filter(Boolean)));
}

function getProjectTasks(project) {
  if (!project) return [];
  const subtaskIds = new Set(Array.isArray(project.subtasks) ? project.subtasks : []);
  return state.tasks.filter((task) => task.projectId === project.id || subtaskIds.has(task.id));
}

function getProjectProgress(project) {
  const tasks = getProjectTasks(project);
  if (tasks.length === 0) {
    return { total: 0, completed: 0, percent: 0 };
  }
  const completed = tasks.filter(isTaskDone).length;
  return {
    total: tasks.length,
    completed,
    percent: Math.round((completed / tasks.length) * 100)
  };
}

function syncProjectProgress() {
  state.projects.forEach((project) => {
    const progress = getProjectProgress(project);
    project.progress = progress.percent;
    if (project.autoComplete !== false && progress.total > 0 && progress.completed === progress.total && project.status !== "done") {
      project.status = "done";
      project.updatedAt = nowISO();
    }
  });
}

function buildDerivedKey(domain, refId, date, refType = "") {
  return [domain || "", refType || "", refId || "", date || ""].join("|");
}

function upsertDerivedTask({
  title,
  notes = "",
  dueDate,
  dueTime = null,
  allDay = true,
  assignees = [],
  recurrence = "none",
  priority = null,
  domain = null,
  refId = null,
  refType = null,
  payment = null,
  details = null
}) {
  const derivedKey = buildDerivedKey(domain, refId, dueDate, refType);
  let existing = state.tasks.find((task) => task.derivedKey && task.derivedKey === derivedKey);
  if (!existing) {
    existing = state.tasks.find(
      (task) =>
        task.category === "derived"
        && task.source
        && (task.source.domain || null) === (domain || null)
        && (task.source.refId || task.source.id || null) === (refId || null)
        && (task.source.refType || task.source.kind) === refType
        && getTaskDueDate(task) === dueDate
    );
  }

  const payload = {
    title,
    notes,
    description: notes,
    allDay,
    start: allDay ? normalizeDayStartIso(dueDate) : toIsoDateTime(dueDate, dueTime || "09:00"),
    end: allDay
      ? normalizeDayEndIso(dueDate)
      : new Date(new Date(toIsoDateTime(dueDate, dueTime || "09:00")).getTime() + 30 * 60000).toISOString(),
    due: { date: dueDate, time: dueTime, allDay },
    durationMin: null,
    status: existing ? existing.status : "todo",
    priority,
    origin: domain || "custom",
    relatedUsers: assignees,
    assignees,
    visibility: "homie",
    category: "derived",
    source: {
      domain,
      refId,
      refType,
      kind: refType || "derived",
      id: refId || ""
    },
    recurrence: typeof recurrence === "string" ? { rule: parseRecurrence(recurrence), end: { type: "never" } } : recurrence,
    detailsByOrigin: domain
      ? { [domain]: details || { refId, refType } }
      : (existing?.detailsByOrigin || {}),
    payment: payment && payment.isPaymentTask
      ? {
        ...payment,
        paid: existing && existing.payment && existing.payment.isPaymentTask
          ? Boolean(existing.payment.paid)
          : Boolean(payment.paid),
        paidAt: existing && existing.payment && existing.payment.isPaymentTask && existing.payment.paid
          ? existing.payment.paidAt || nowISO()
          : (payment.paidAt || null)
      }
      : null,
    derivedKey
  };

  if (existing) {
    Object.assign(existing, normalizeTask({ ...existing, ...payload, updatedAt: nowISO() }));
    return existing;
  }
  return createTask(payload);
}

function parseRecurrence(frequency) {
  const value = String(frequency || "").toLowerCase();
  if (!value || value === "once") return "none";
  if (["daily", "weekly", "biweekly", "monthly", "yearly", "custom"].includes(value)) return value;
  if (value.includes("biweek") || value.includes("quincenal") || value.includes("cada 2")) return "biweekly";
  if (value.includes("diario") || value.includes("diaria") || value.includes("daily")) return "daily";
  if (value.includes("semanal") || value.includes("weekly") || value.includes("semana")) return "weekly";
  if (value.includes("mensual") || value.includes("monthly") || value.includes("mes")) return "monthly";
  if (value.includes("anual") || value.includes("yearly") || value.includes("year")) return "yearly";
  return "custom";
}

function shouldGenerateOnDate(template, recurrence, date) {
  const anchor = template.anchorDate || isoToDate(template.createdAt) || date;
  if (date < anchor) return false;
  if (recurrence === "custom" && template.customInterval && !(template.customDays || []).length) {
    return Math.round((dateValue(date) - dateValue(anchor)) / 86400000) % Number(template.customInterval) === 0;
  }
  return isOccurrenceOnDate({start:normalizeDayStartIso(anchor), recurrence:{enabled:recurrence !== "none", ruleType:recurrence, interval:recurrence === "biweekly" ? 2 : 1, daysOfWeek:template.customDays || [], range:{startDate:anchor}}}, date);
}

function ensureTemplateTasksForDate(date) {
  state.taskTemplates.forEach((template) => {
    if (!template.active) return;
    const recurrence = parseRecurrence(template.frequency);
    if (!shouldGenerateOnDate(template, recurrence, date)) return;

    const existing = state.tasks.find(
      (task) =>
        task.source &&
        task.source.kind === "routine" &&
        task.source.id === template.id &&
        getTaskDueDate(task) === date
    );
    if (existing) {
      if (!isTaskDone(existing)) {
        existing.title = template.title;
        existing.notes = template.description || "";
        existing.description = template.description || "";
        existing.assignees = template.assignedToRoommateId ? [template.assignedToRoommateId] : [];
        existing.assignedToRoommateId = template.assignedToRoommateId || "";
        existing.updatedAt = nowISO();
      }
      return;
    }

    createTask({
      title: template.title,
      notes: template.description || "",
      description: template.description || "",
      taskType: "routine",
      category: "operational",
      source: { domain: null, refId: template.id, refType: "routine", kind: "routine", id: template.id },
      assignees: template.assignedToRoommateId ? [template.assignedToRoommateId] : [],
      assignedToRoommateId: template.assignedToRoommateId || "",
      due: { date, time: null, allDay: true },
      recurrence: { rule: "none", end: { type: "never" } },
      status: "todo"
    });
  });
}

function ensureTemplateTasksForToday() {
  ensureTemplateTasksForDate(todayISO());
}

function ensureTemplateTasksForUpcoming(days) {
  const start = new Date(todayISO());
  for (let offset = 0; offset <= days; offset += 1) {
    const date = new Date(start);
    date.setDate(start.getDate() + offset);
    const dateString = date.toISOString().slice(0, 10);
    ensureTemplateTasksForDate(dateString);
  }
}

function ensureResponsibilityTasksForDate(date) {
  state.responsibilities.forEach((responsibility) => {
    if (!responsibility.active) return;
    const recurrence = parseRecurrence(responsibility.frequency);
    if (!shouldGenerateOnDate(responsibility, recurrence, date)) return;
    const assignees = getResponsibilityAssignees(responsibility);
    upsertDerivedTask({
      title: responsibility.title,
      notes: responsibility.description || "Responsabilidad del hogar",
      dueDate: date,
      allDay: true,
      assignees,
      recurrence,
      priority: responsibility.priority || null,
      domain: "responsibility",
      refId: responsibility.id,
      refType: "recurringResponsibility",
      details: {
        responsibilityId: responsibility.id,
        assignedRoles: responsibility.assignedRoles || []
      }
    });
    const task = state.tasks.find(
      (item) =>
        item.source?.domain === "responsibility" &&
        item.source?.refId === responsibility.id &&
        getTaskDueDate(item) === date
    );
    if (task) {
      task.category = "derived";
      task.categoryId = responsibility.categoryId || task.categoryId || null;
      task.visibility = responsibility.visibility || "homie";
      task.assignedRoles = responsibility.assignedRoles || [];
    }
  });
}

function ensureResponsibilitiesTasksForUpcoming(days) {
  const start = new Date(todayISO());
  for (let offset = 0; offset <= days; offset += 1) {
    const date = new Date(start);
    date.setDate(start.getDate() + offset);
    ensureResponsibilityTasksForDate(date.toISOString().slice(0, 10));
  }
}

function ensureLivingTasksForToday() {
  const today = todayISO();
  const ownerId = getDefaultOwnerId();
  state.plants.forEach((plant) => {
    const interval = Number(plant.waterEveryDays) || 0;
    if (interval <= 0) return;
    const last = plant.lastWatered || addDays(today, -interval);
    const nextDate = addDays(last, interval);
    if (dateValue(nextDate) > dateValue(today)) return;
    upsertDerivedTask({
      title: `Regar ${plant.name}`,
      notes: `Riego programado cada ${interval} días${plant.location ? ` · ${plant.location}` : ""}.`,
      dueDate: today,
      allDay: true,
      assignees: ownerId ? [ownerId] : [],
      recurrence: "daily",
      domain: "plants",
      refId: plant.id,
      refType: "plant-care"
    });
  });
  state.pets.forEach((pet) => {
    upsertDerivedTask({
      title: `Alimentar ${pet.name}`,
      notes: pet.feedingInfo ? `Horario sugerido: ${pet.feedingInfo}` : "Cuidado diario de mascota.",
      dueDate: today,
      allDay: true,
      assignees: ownerId ? [ownerId] : [],
      recurrence: "daily",
      domain: "pets",
      refId: pet.id,
      refType: "pet-care"
    });
    if (pet.vaccineDate && dateValue(pet.vaccineDate) <= dateValue(today)) {
      upsertDerivedTask({
        title: `Vacuna de ${pet.name}`,
        notes: pet.vet ? `Veterinario: ${pet.vet}` : "Recordatorio de vacuna.",
        dueDate: pet.vaccineDate,
        allDay: true,
        assignees: ownerId ? [ownerId] : [],
        recurrence: "none",
        domain: "pets",
        refId: pet.id,
        refType: "pet-vaccine"
      });
    }
    if (pet.groomingDate && dateValue(pet.groomingDate) <= dateValue(today)) {
      upsertDerivedTask({
        title: `Grooming de ${pet.name}`,
        notes: "Baño, corte o cuidado programado.",
        dueDate: pet.groomingDate,
        allDay: true,
        assignees: ownerId ? [ownerId] : [],
        recurrence: "none",
        domain: "pets",
        refId: pet.id,
        refType: "pet-grooming"
      });
    }
  });
}

function ensureInventoryTasksForToday() {
  const today = todayISO();
  const ownerId = getDefaultOwnerId();
  state.inventory.forEach((item) => {
    const current = Number(item.quantity || 0);
    const min = Number(item.minQuantity || 0);
    if (min <= 0 || current > min) return;
    upsertDerivedTask({
      title: `Comprar ${item.name}`,
      notes: `Stock bajo (${current}${item.unit ? ` ${item.unit}` : ""}, mínimo ${min}).`,
      dueDate: today,
      allDay: true,
      assignees: ownerId ? [ownerId] : [],
      recurrence: "none",
      domain: "inventory",
      refId: item.id,
      refType: "inventory-low-stock"
    });
  });

  const shopping = getMainShoppingList();
  (shopping.items || []).forEach((item) => {
    if (item.done) return;
    upsertDerivedTask({
      title: `Comprar ${item.name}`,
      notes: `Lista de compras${item.quantity ? ` (${item.quantity}${item.unit ? ` ${item.unit}` : ""})` : ""}`,
      dueDate: today,
      allDay: true,
      assignees: ownerId ? [ownerId] : [],
      recurrence: "none",
      domain: "inventory",
      refId: item.id,
      refType: "shopping-item"
    });
  });
}

function ensureTemplateTasksForMonth(year, month) {
  const daysInMonth = new Date(year, month + 1, 0).getDate();
  for (let day = 1; day <= daysInMonth; day += 1) {
    const dateString = `${year}-${pad2(month + 1)}-${pad2(day)}`;
    ensureTemplateTasksForDate(dateString);
  }
}

function getServiceDueDate(service, year, month) {
  const dueDay = Number(service.dueDay);
  if (!dueDay) return "";
  const daysInMonth = new Date(year, month + 1, 0).getDate();
  const day = Math.min(Math.max(1, dueDay), daysInMonth);
  return `${year}-${pad2(month + 1)}-${pad2(day)}`;
}

function getServiceDueDatesForMonth(service, year, month) {
  const daysInMonth = new Date(year, month + 1, 0).getDate();
  const recurrence = service.recurrence || "monthly";
  const startDay = Math.min(Math.max(1, Number(service.dueDay) || 1), daysInMonth);
  if (recurrence === "weekly") {
    const dates = [];
    for (let day = startDay; day <= daysInMonth; day += 7) {
      dates.push(`${year}-${pad2(month + 1)}-${pad2(day)}`);
    }
    return dates;
  }
  if (recurrence === "biweekly") {
    const second = Math.min(startDay + 14, daysInMonth);
    if (second === startDay) {
      return [`${year}-${pad2(month + 1)}-${pad2(startDay)}`];
    }
    return [
      `${year}-${pad2(month + 1)}-${pad2(startDay)}`,
      `${year}-${pad2(month + 1)}-${pad2(second)}`
    ];
  }
  const monthlyDate = getServiceDueDate(service, year, month);
  return monthlyDate ? [monthlyDate] : [];
}

function ensureFinanceTasks() {
  const today = new Date();
  const currentKey = `${today.getFullYear()}-${pad2(today.getMonth() + 1)}`;
  const nextMonth = today.getMonth() === 11 ? { year: today.getFullYear() + 1, month: 0 } : { year: today.getFullYear(), month: today.getMonth() + 1 };
  const nextKey = `${nextMonth.year}-${pad2(nextMonth.month + 1)}`;
  const calendarKey = `${calendarState.year}-${pad2(calendarState.month + 1)}`;
  const agendaKey = monthKeyFromDate(agendaState.selectedDate);

  const monthKeys = new Set([currentKey, nextKey, calendarKey, agendaKey, financeState.budgetMonth]);
  monthKeys.forEach((key) => {
    const parsed = parseMonthKey(key);
    ensureFinanceTasksForMonth(parsed.year, parsed.month);
  });
}

function ensureFinanceTasksForMonth(year, month) {
  state.services.forEach((service) => {
    ensureFinanceTaskForService(service, year, month);
  });
  state.sharedExpenses.forEach((expense) => {
    ensureSharedExpenseTasksForMonth(expense, year, month);
  });
  ensureIncomeTasksForMonth(year, month);
}

function ensureIncomeTasksForMonth(year, month) {
  const monthKey = `${year}-${pad2(month + 1)}`;
  getEntries()
    .filter((entry) => String(entry.date || "").startsWith(monthKey))
    .filter((entry) => entry.showInCalendar !== false)
    .forEach((entry) => {
      upsertDerivedTask({
        title: `Ingreso: ${entry.source || "Entrada"}`,
        notes: `Ingreso registrado (${formatAmount(Number(entry.amount || 0))})`,
        dueDate: entry.date,
        allDay: true,
        assignees: entry.ownerId ? [entry.ownerId] : [],
        recurrence: "none",
        domain: "finance",
        refId: entry.id,
        refType: "income",
        details: {
          incomeId: entry.id,
          kind: "income",
          amount: Number(entry.amount || 0),
          scope: entry.scope || "household",
          ownerId: entry.ownerId || ""
        }
      });
    });
}

function syncAbonosToTasks() {
  getAbonos().forEach((abono) => {
    linkAbonoToTask(abono);
  });
}

function ensureFinanceTaskForService(service, year, month) {
  const dueDates = getServiceDueDatesForMonth(service, year, month);
  const monthKey = `${year}-${pad2(month + 1)}`;
  const splitPreview = getServiceSplitPreview(service, monthKey);
  dueDates.forEach((dueDate) => {
    const serviceAmount = getServiceAmountForMonth(service, monthKey) || Number(service.estimatedAmount || 0);
    upsertDerivedTask({
      title: `Pagar ${service.name}`,
      notes: `Servicio ${service.name}`,
      dueDate,
      allDay: true,
      assignees: service.payerId ? [service.payerId] : [],
      recurrence: service.recurrence || "monthly",
      domain: "finance",
      refId: service.id,
      refType: "recurringExpense",
      details: {
        expenseId: service.id,
        kind: "due",
        amount: serviceAmount,
        split: splitPreview
      },
      payment: {
        isPaymentTask: true,
        amount: serviceAmount,
        currency: state.household?.currency || "CRC",
        paid: false,
        paidAt: null,
        relatedProfiles: service.payerId ? [service.payerId] : []
      }
    });

    const fragmentation = service.fragmentation && typeof service.fragmentation === "object"
      ? service.fragmentation
      : { enabled: false, plan: "single", parts: [] };
    if (!fragmentation.enabled) return;
    const parts = Array.isArray(fragmentation.parts) ? fragmentation.parts : [];
    parts.forEach((part, index) => {
      const partDue = part.dueDate || dueDate;
      if (!partDue || !part.targetAmount) return;
      upsertDerivedTask({
        title: `Abono ${service.name} (${index + 1}/${parts.length || 1})`,
        notes: `Abono previo para ${service.name}`,
        dueDate: partDue,
        allDay: true,
        assignees: service.payerId ? [service.payerId] : [],
        recurrence: "none",
        domain: "finance",
        refId: service.id,
        refType: "recurringExpenseInstallment",
        details: {
          expenseId: service.id,
          kind: "installment",
          dueDate: partDue,
          targetAmount: Number(part.targetAmount || 0),
          index: index + 1,
          totalParts: parts.length || 1
        },
        payment: {
          isPaymentTask: true,
          amount: Number(part.targetAmount || 0),
          currency: state.household?.currency || "CRC",
          paid: false,
          paidAt: null,
          relatedProfiles: service.payerId ? [service.payerId] : []
        }
      });
    });
  });

  const contributionPlan = service.contributionPlan && typeof service.contributionPlan === "object"
    ? service.contributionPlan
    : { enabled: false };
  if (contributionPlan.enabled) {
    const contributionParts = getServiceContributionSchedule(service, year, month, dueDates[0], splitPreview);
    contributionParts.forEach((part) => {
      upsertDerivedTask({
        title: `Abono ${service.name} - ${getUserName(part.userId)}`,
        notes: `Contribución esperada ${formatAmount(part.targetAmount)} antes del pago final.`,
        dueDate: part.dueDate,
        allDay: true,
        assignees: part.userId ? [part.userId] : [],
        recurrence: "none",
        domain: "finance",
        refId: `${service.id}:${part.userId}:${part.index}`,
        refType: "recurringExpenseContribution",
        details: {
          expenseId: service.id,
          kind: "contribution",
          roommateId: part.userId,
          targetAmount: part.targetAmount,
          finalPaymentDate: dueDates[0] || "",
          index: part.index,
          totalParts: part.totalParts
        },
        payment: {
          isPaymentTask: true,
          amount: part.targetAmount,
          currency: state.household?.currency || "CRC",
          paid: false,
          paidAt: null,
          relatedProfiles: part.userId ? [part.userId] : []
        }
      });
    });
  }
}

function getServiceSplitPreview(service, monthKey) {
  const total = getServiceAmountForMonth(service, monthKey) || Number(service.estimatedAmount || 0);
  const split = service.split && typeof service.split === "object"
    ? service.split
    : {
      type: service.reglaDivision === "percentage"
        ? "percentage"
        : service.reglaDivision === "fixed"
          ? "fixedAmounts"
          : (service.esCompartido ? "equal" : "onlyResponsible"),
      participants: (service.participants || []).map((item) => ({
        userId: item.userId || item.roommateId || item.id || "",
        enabled: item.enabled !== false,
        percentage: Number(item.porcentaje || item.percentage || 0),
        amount: Number(item.monto || item.amount || 0)
      }))
    };
  const enabled = (split.participants || []).filter((item) => item.enabled !== false && item.userId);
  if (split.type === "onlyResponsible") {
    return service.payerId ? [{ userId: service.payerId, dueAmount: total }] : [];
  }
  if (enabled.length === 0) return [];
  if (split.type === "percentage") {
    return enabled.map((item) => ({
      userId: item.userId,
      dueAmount: total * ((Number(item.percentage || 0) || 0) / 100)
    }));
  }
  if (split.type === "fixedAmounts") {
    return enabled.map((item) => ({
      userId: item.userId,
      dueAmount: Number(item.amount || 0) || 0
    }));
  }
  const equal = total / enabled.length;
  return enabled.map((item) => ({ userId: item.userId, dueAmount: equal }));
}

function getServiceContributionDates(year, month, dueDate, frequency) {
  const dueDay = Number(String(dueDate || "").slice(8, 10)) || 28;
  const safeFinalContributionDay = Math.max(1, dueDay - 2);
  const rawDays = frequency === "weekly"
    ? [7, 14, 21, safeFinalContributionDay]
    : (frequency === "monthly" ? [safeFinalContributionDay] : [15, safeFinalContributionDay]);
  const maxDay = new Date(year, month + 1, 0).getDate();
  return Array.from(new Set(rawDays.map((day) => Math.min(Math.max(1, day), maxDay))))
    .sort((a, b) => a - b)
    .filter((day) => day <= dueDay)
    .map((day) => `${year}-${pad2(month + 1)}-${pad2(day)}`);
}

function getServiceContributionSchedule(service, year, month, dueDate, splitPreview) {
  const plan = service.contributionPlan || { enabled: false, frequency: "biweekly" };
  if (!plan.enabled) return [];
  const dates = getServiceContributionDates(year, month, dueDate, plan.frequency || "biweekly");
  if (dates.length === 0) return [];
  const participants = (splitPreview && splitPreview.length > 0)
    ? splitPreview
    : (service.payerId ? [{ userId: service.payerId, dueAmount: getServiceAmountForMonth(service, `${year}-${pad2(month + 1)}`) || Number(service.estimatedAmount || 0) }] : []);
  return participants.flatMap((participant) => {
    const targetAmount = Number(participant.dueAmount || 0) / dates.length;
    return dates.map((due, index) => ({
      userId: participant.userId,
      dueDate: due,
      targetAmount,
      index: index + 1,
      totalParts: dates.length
    }));
  });
}

function getServiceContributionSummary(service, monthKey) {
  const splitPreview = getServiceSplitPreview(service, monthKey);
  const paidByUser = {};
  getAbonos()
    .filter((abono) => abono.targetType === "servicio" && abono.targetId === service.id && monthKeyFromDate(abono.fecha) === monthKey)
    .forEach((abono) => {
      paidByUser[abono.roommateId] = (paidByUser[abono.roommateId] || 0) + Number(abono.monto || 0);
    });
  return splitPreview.map((item) => {
    const expected = Number(item.dueAmount || 0);
    const paid = Number(paidByUser[item.userId] || 0);
    return {
      userId: item.userId,
      expected,
      paid,
      remaining: Math.max(0, expected - paid)
    };
  });
}

function getShoppingLineTotal(item) {
  const qty = item.quantity === "" || item.quantity == null ? 1 : Number(item.quantity);
  const price = Number(item.estimatedPrice || 0);
  return Number.isFinite(qty) && qty >= 0 && Number.isFinite(price) && price >= 0 ? Math.round(qty * price * 100) / 100 : 0;
}

function getPurchasedShoppingItems() {
  const list = getMainShoppingList();
  return (list.items || []).filter((item) => item.done);
}

function applyShoppingItemsToInventory(items) {
  items.forEach((shoppingItem) => {
    let inventoryItem = shoppingItem.linkedInventoryId
      ? state.inventory.find((item) => item.id === shoppingItem.linkedInventoryId)
      : null;
    if (!inventoryItem) {
      inventoryItem = state.inventory.find((item) => normalizeNameKey(item.name) === normalizeNameKey(shoppingItem.name));
    }
    if (!inventoryItem) {
      inventoryItem = normalizeInventoryItem({
        id: generateId("i"),
        name: shoppingItem.name,
        quantity: 0,
        unit: shoppingItem.unit || "",
        category: "Compras"
      });
      state.inventory.push(inventoryItem);
    }
    inventoryItem.quantity = Number(inventoryItem.quantity || 0) + (Number(shoppingItem.quantity) || 1);
    inventoryItem.unit = shoppingItem.unit || inventoryItem.unit || "";
    inventoryItem.lastPurchasePrice = Number(shoppingItem.estimatedPrice || 0);
    inventoryItem.estimatedCurrentPrice = Number(shoppingItem.estimatedPrice || 0);
    inventoryItem.lastPurchaseDate = todayISO();
  });
}

function createExpenseFromShoppingItems(items) {
  const total = items.reduce((sum, item) => sum + getShoppingLineTotal(item), 0);
  if (total <= 0) return null;
  const budgetId = qs("#shopping-budget-compare")?.value || "";
  const budget = state.budgets.find((item) => item.id === budgetId);
  const expense = {
    id: generateId("exp"),
    amount: total,
    category: budget?.category || "Comida/Super",
    date: todayISO(),
    note: `Compra confirmada: ${items.map((item) => item.name).join(", ")}`,
    scope: budget?.scope || "household",
    ownerId: budget?.ownerId || "",
    presupuestoId: budget?.id || ""
  };
  state.expenses.push(expense);
  return expense;
}

function getSharedExpenseScheduleParts(expense, year, month) {
  const total = Number(expense.totalAmount) || 0;
  if (expense.schedule && expense.schedule.type === "two-part") {
    const part1Amount = Number(expense.schedule.part1Amount) || Math.round(total / 2);
    const part2Amount = total - part1Amount;
    const part1Day = clampDay(expense.schedule.part1Day || 1, year, month);
    const part2Day = clampDay(expense.schedule.part2Day || 15, year, month);
    return [
      { key: "part1", amount: part1Amount, dueDate: `${year}-${pad2(month + 1)}-${pad2(part1Day)}` },
      { key: "part2", amount: part2Amount, dueDate: `${year}-${pad2(month + 1)}-${pad2(part2Day)}` }
    ];
  }

  const dueDay = clampDay(expense.schedule && expense.schedule.dueDay ? expense.schedule.dueDay : 1, year, month);
  return [
    { key: "single", amount: total, dueDate: `${year}-${pad2(month + 1)}-${pad2(dueDay)}` }
  ];
}

function getSharedExpenseShares(expense) {
  const total = Number(expense.totalAmount) || 0;
  const roommates = state.users;
  const shares = {};
  if (expense.splitRule === "custom" && expense.customSplits && Object.keys(expense.customSplits).length > 0) {
    const entries = Object.keys(expense.customSplits).map((roommateId) => ({
      roommateId,
      value: Number(expense.customSplits[roommateId]) || 0
    }));
    const totalCustom = entries.reduce((sum, entry) => sum + entry.value, 0);
    const looksLikePercentage = totalCustom > 0 && totalCustom <= 100.01;
    entries.forEach((entry) => {
      shares[entry.roommateId] = looksLikePercentage
        ? (total * (entry.value / 100))
        : entry.value;
    });
    return shares;
  }

  const count = roommates.length || 1;
  const share = total / count;
  roommates.forEach((roommate) => {
    shares[roommate.id] = share;
  });
  return shares;
}

function getSharedExpenseContributions(expenseId, monthKey) {
  const contributions = getAbonos()
    .filter((item) => item.targetType === "gastoCompartido" && item.targetId === expenseId && monthKeyFromDate(item.fecha) === monthKey)
    .map((item) => ({
      roommateId: item.roommateId,
      amount: item.monto
    }));
  const totals = {};
  contributions.forEach((item) => {
    totals[item.roommateId] = (totals[item.roommateId] || 0) + Number(item.amount || 0);
  });
  const totalPaid = contributions.reduce((sum, item) => sum + Number(item.amount || 0), 0);
  return { totals, totalPaid };
}

function getMissingSharedExpenseContributions(monthKey) {
  const missing = [];
  state.sharedExpenses.forEach((expense) => {
    const shares = getSharedExpenseShares(expense);
    const { totals } = getSharedExpenseContributions(expense.id, monthKey);
    Object.keys(shares).forEach((roommateId) => {
      const expected = Number(shares[roommateId] || 0);
      const paid = Number(totals[roommateId] || 0);
      const delta = expected - paid;
      if (delta > 0.01) {
        missing.push({ expenseId: expense.id, roommateId, amount: delta });
      }
    });
  });
  return missing;
}

function ensureSharedExpenseTasksForMonth(expense, year, month) {
  const monthKey = `${year}-${pad2(month + 1)}`;
  const parts = getSharedExpenseScheduleParts(expense, year, month);
  const shares = getSharedExpenseShares(expense);
  const ownerId = expense.ownerId || "";

  parts.forEach((part) => {
    if (!part.dueDate) return;
    if (expense.assigneeRule === "per-roommate") {
      Object.keys(shares).forEach((roommateId) => {
        const existing = state.tasks.find(
          (task) =>
            task.source &&
            task.source.kind === "sharedExpense" &&
            task.source.id === expense.id &&
            task.source.part === part.key &&
            task.source.roommateId === roommateId &&
            task.dueDate &&
            task.dueDate.startsWith(monthKey)
        );
        const amountShare = Number(shares[roommateId] || 0);
        const partShare = expense.totalAmount ? (amountShare * (part.amount / expense.totalAmount)) : amountShare;
        const title = `${expense.name} ${part.key === "single" ? "" : part.key === "part1" ? "(Parte 1)" : "(Parte 2)"}`.trim();
        const description = `Aporte ${formatAmount(partShare)}`;
        if (existing) {
          if (!isTaskDone(existing)) {
            existing.title = title;
            existing.notes = description;
            existing.description = description;
            existing.assignees = roommateId ? [roommateId] : [];
            existing.assignedToRoommateId = roommateId;
            existing.due = { date: part.dueDate, time: null, allDay: true };
            existing.dueDate = part.dueDate;
            existing.recurrence = { enabled:false, ruleType:"monthly", interval:1, range:{startDate:part.dueDate,endDate:null} };
            existing.updatedAt = nowISO();
          }
          return;
        }
        createTask({
          title,
          notes: description,
          description,
          taskType: "finance",
          category: "derived",
          source: { domain: "finance", refId: expense.id, refType: "sharedExpense", kind: "sharedExpense", id: expense.id, part: part.key, roommateId },
          assignees: roommateId ? [roommateId] : [],
          assignedToRoommateId: roommateId,
          due: { date: part.dueDate, time: null, allDay: true },
          recurrence: { rule: "monthly", end: { type: "never" } },
          status: "todo",
          payment: {
            isPaymentTask: true,
            amount: partShare,
            currency: state.household?.currency || "CRC",
            paid: false,
            paidAt: null,
            relatedProfiles: roommateId ? [roommateId] : []
          }
        });
      });
    } else {
      const existing = state.tasks.find(
        (task) =>
          task.source &&
          task.source.kind === "sharedExpense" &&
          task.source.id === expense.id &&
          task.source.part === part.key &&
          task.dueDate &&
          task.dueDate.startsWith(monthKey)
      );
      const title = `${expense.name} ${part.key === "single" ? "" : part.key === "part1" ? "(Parte 1)" : "(Parte 2)"}`.trim();
      const description = `Total ${formatAmount(part.amount)}`;
      if (existing) {
        if (!isTaskDone(existing)) {
          existing.title = title;
          existing.notes = description;
          existing.description = description;
          existing.assignees = ownerId ? [ownerId] : [];
          existing.assignedToRoommateId = ownerId;
          existing.due = { date: part.dueDate, time: null, allDay: true };
          existing.dueDate = part.dueDate;
          existing.recurrence = { enabled:false, ruleType:"monthly", interval:1, range:{startDate:part.dueDate,endDate:null} };
          existing.updatedAt = nowISO();
        }
        return;
      }
      createTask({
        title,
        notes: description,
        description,
        taskType: "finance",
        category: "derived",
        source: { domain: "finance", refId: expense.id, refType: "sharedExpense", kind: "sharedExpense", id: expense.id, part: part.key },
        assignees: ownerId ? [ownerId] : [],
        assignedToRoommateId: ownerId,
        due: { date: part.dueDate, time: null, allDay: true },
        recurrence: { rule: "monthly", end: { type: "never" } },
        status: "todo",
        payment: {
          isPaymentTask: true,
          amount: part.amount,
          currency: state.household?.currency || "CRC",
          paid: false,
          paidAt: null,
          relatedProfiles: ownerId ? [ownerId] : []
        }
      });
    }
  });
}

function syncSharedExpenseTasksFromContributions() {
  const monthKey = monthKeyFromDate(todayISO());
  state.sharedExpenses.forEach((expense) => {
    const parts = getSharedExpenseScheduleParts(expense, Number(monthKey.split("-")[0]), Number(monthKey.split("-")[1]) - 1);
    const shares = getSharedExpenseShares(expense);
    const { totals, totalPaid } = getSharedExpenseContributions(expense.id, monthKey);

    if (expense.assigneeRule === "per-roommate") {
      Object.keys(shares).forEach((roommateId) => {
        const paid = totals[roommateId] || 0;
        parts.forEach((part) => {
          const partShare = expense.totalAmount ? (shares[roommateId] * (part.amount / expense.totalAmount)) : shares[roommateId];
          const task = state.tasks.find(
            (item) =>
              item.source &&
              item.source.kind === "sharedExpense" &&
              item.source.id === expense.id &&
              item.source.part === part.key &&
              item.source.roommateId === roommateId &&
              item.dueDate &&
              item.dueDate.startsWith(monthKey)
          );
          if (task && paid >= partShare) {
            setTaskStatus(task, "done");
          }
        });
      });
      return;
    }

    parts.forEach((part) => {
      const task = state.tasks.find(
        (item) =>
          item.source &&
          item.source.kind === "sharedExpense" &&
          item.source.id === expense.id &&
          item.source.part === part.key &&
          item.dueDate &&
          item.dueDate.startsWith(monthKey)
      );
      if (task && totalPaid >= part.amount) {
        setTaskStatus(task, "done");
      }
    });
  });
}

function syncServiceContributionTasksFromAbonos() {
  state.tasks
    .filter((task) => task.source?.domain === "finance" && task.source?.refType === "recurringExpenseContribution")
    .forEach((task) => {
      const financeDetails = task.detailsByOrigin?.finance || {};
      const serviceId = financeDetails.expenseId || "";
      const roommateId = financeDetails.roommateId || "";
      const targetAmount = Number(financeDetails.targetAmount || task.payment?.amount || 0);
      const monthKey = monthKeyFromDate(getTaskDueDate(task) || todayISO());
      const paid = getAbonos()
        .filter((abono) =>
          abono.targetType === "servicio" &&
          abono.targetId === serviceId &&
          abono.roommateId === roommateId &&
          monthKeyFromDate(abono.fecha) === monthKey
        )
        .reduce((sum, abono) => sum + Number(abono.monto || 0), 0);
      if (targetAmount > 0 && paid >= targetAmount) {
        setTaskStatus(task, "done");
      }
    });
}

function markTemplateTaskDoneToday(template) {
  const today = todayISO();
  const existing = state.tasks.find(
    (task) =>
      task.source &&
      task.source.kind === "routine" &&
      task.source.id === template.id &&
      task.dueDate === today
  );
  if (existing) {
    setTaskStatus(existing, "done");
    return;
  }

  createTask({
    title: template.title,
    notes: template.description || "",
    description: template.description || "",
    taskType: "routine",
    category: "operational",
    source: { domain: null, refId: template.id, refType: "routine", kind: "routine", id: template.id },
    assignees: template.assignedToRoommateId ? [template.assignedToRoommateId] : [],
    assignedToRoommateId: template.assignedToRoommateId || "",
    due: { date: today, time: null, allDay: true },
    recurrence: { rule: parseRecurrence(template.frequency), end: { type: "never" } },
    status: "done"
  });
}

function linkAbonoToTask(abono) {
  if (!abono || abono.targetType !== "servicio" || !abono.targetId) return;
  const paymentMonth = monthKeyFromDate(abono.fecha || todayISO());
  let existing = state.tasks.find(
    (task) =>
      task.source &&
      task.source.domain === "finance" &&
      (task.source.id === abono.targetId || task.source.refId === abono.targetId || task.detailsByOrigin?.finance?.expenseId === abono.targetId) &&
      (!task.detailsByOrigin?.finance?.roommateId || task.detailsByOrigin.finance.roommateId === abono.roommateId) &&
      task.dueDate === (abono.fecha || "")
  );
  if (!existing) {
    existing = state.tasks.find(
    (task) =>
      task.source &&
      task.source.domain === "finance" &&
      (task.source.id === abono.targetId || task.source.refId === abono.targetId || task.detailsByOrigin?.finance?.expenseId === abono.targetId) &&
      (!task.detailsByOrigin?.finance?.roommateId || task.detailsByOrigin.finance.roommateId === abono.roommateId) &&
      task.dueDate &&
      task.dueDate.startsWith(paymentMonth)
    );
  }

  if (existing) {
    setTaskStatus(existing, "done");
    abono.taskId = existing.id;
    return;
  }

  const serviceName = getServiceName(abono.targetId);
  const newTask = createTask({
    title: `Abono ${serviceName}`,
    notes: "Abono registrado",
    description: "Abono registrado",
    taskType: "finance",
    category: "derived",
    source: { domain: "finance", refId: abono.targetId, refType: "payment", kind: "financeService", id: abono.targetId },
    assignees: abono.roommateId ? [abono.roommateId] : [],
    assignedToRoommateId: abono.roommateId || "",
    due: { date: abono.fecha || todayISO(), time: null, allDay: true },
    recurrence: { rule: "none", end: { type: "never" } },
    status: "done"
  });
  abono.taskId = newTask.id;
}

function init() {
  restoreActiveProfile();
  setupAccessibility();
  applyNavPosition();
  setupNavigation();
  setupDashboardSubtabs();
  setupRoommateSubtabs();
  setupTasksSubtabs();
  setupConfigSubtabs();
  setupBackToTop();
  setupImportExport();
  setupLocalStorage();
  setupDataSource();
  setupAutoSaveToggle();
  setupRoleControls();
  setupTaskFrequencyControls();
  setupFinanceControls();
  setupFinanceSubtabs();
  setupFinanceExpenseSubtabs();
  setupNotesSubtabs();
  setupSettingsControls();
  setupForms();
  setupProfileSwitcher();
  setupListActions();
  setupCalendarControls();
  mountTaskEmbeddedModules();
  ensureDefaultDates();
  setupValidation();
  setupV2();
  renderAll();
  const initialSection = securityState.envelope ? activeMainSection : "section-data";
  activeMainSection = initialSection;
  setActiveSection(initialSection, false);
}

document.addEventListener("DOMContentLoaded", init);

function restoreActiveProfile() {
  activeProfileId = localStorage.getItem("homie-active-profile-id") || state.activeProfileId || "";
}

function persistActiveProfile() {
  localStorage.setItem("homie-active-profile-id", activeProfileId || "");
  state.activeProfileId = activeProfileId || "";
}

function applyNavPosition() {
  document.body.classList.toggle("nav-bottom-enabled", uiState.navPosition === "bottom");
}

function setupDashboardSubtabs() {
  const buttons = qsa(".dashboard-subtab-btn[data-dashboard-tab]");
  if (buttons.length === 0) return;
  const activate = (tab) => {
    activeDashboardView = tab;
    buttons.forEach((button) => {
      const isActive = button.dataset.dashboardTab === tab;
      button.classList.toggle("active", isActive);
      button.setAttribute("aria-selected", isActive ? "true" : "false");
    });
    qsa(".dashboard-view").forEach((view) => {
      view.classList.toggle("active", view.dataset.dashboardView === tab);
    });
  };
  buttons.forEach((button) => {
    button.addEventListener("click", () => activate(button.dataset.dashboardTab));
  });
  activate(activeDashboardView || "overview");
}

function setupNavigation() {
  const buttons = qsa(".nav-btn");
  buttons.forEach((btn) => {
    btn.addEventListener("click", (event) => {
      event.preventDefault();
      setActiveSection(btn.dataset.target, true);
    });
  });

  const nav = qs("#main-nav");
  if (nav) {
    nav.addEventListener("keydown", (event) => {
      const keys = ["ArrowLeft", "ArrowRight", "Home", "End"];
      if (!keys.includes(event.key)) return;
      event.preventDefault();
      const list = qsa(".nav-btn");
      const current = document.activeElement;
      const index = list.indexOf(current);
      if (index < 0) return;
      let nextIndex = index;
      if (event.key === "ArrowRight") nextIndex = (index + 1) % list.length;
      if (event.key === "ArrowLeft") nextIndex = (index - 1 + list.length) % list.length;
      if (event.key === "Home") nextIndex = 0;
      if (event.key === "End") nextIndex = list.length - 1;
      list[nextIndex].focus();
      setActiveSection(list[nextIndex].dataset.target, true);
    });
  }

  const notesLink = qs("#dashboard-notes-link");
  if (notesLink) {
    notesLink.addEventListener("click", () => {
      setActiveSection("section-notes", true);
    });
  }

  // Los accesos de Inicio usan las pestañas existentes para conservar sus flujos.
  qsa("[data-go-section]").forEach((shortcut) => {
    shortcut.addEventListener("click", () => {
      const sectionId = shortcut.dataset.goSection;
      if (!qs(`#${sectionId}`)) return;
      setActiveSection(sectionId, true);
      const tab = shortcut.dataset.goTab;
      const selectorBySection = {
        "section-tasks": ".task-subtab-btn",
        "section-finance": ".subtab-btn[data-finance-tab]",
        "section-notes": ".notes-subtab-btn"
      };
      const tabButton = qsa(selectorBySection[sectionId] || "[data-nonexistent]").find((button) =>
        button.dataset.taskTab === tab || button.dataset.financeTab === tab || button.dataset.notesTab === tab
      );
      tabButton?.click();
      if (shortcut.dataset.goTab === "calendar") { setAgendaDate(todayISO()); setCalendarPanel("day"); renderCalendar(); renderAgendaDay(); }
      if (shortcut.dataset.goTab === "inventory") setInventoryViewV2("shopping");
    });
  });
}

function setSectionHint(id, descriptions, tab) {
  const hint = qs(id);
  if (hint) hint.textContent = descriptions[tab] || "";
}

function setActiveSection(sectionId, scrollToSection) {
  activeMainSection = sectionId;
  qsa(".nav-btn").forEach((button) => {
    const active = button.dataset.target === sectionId;
    button.classList.toggle("active", active);
    button.setAttribute("aria-selected", active ? "true" : "false");
  });
  qsa(".app-section").forEach((section) => {
    section.classList.toggle("active", section.id === sectionId);
  });
  if (scrollToSection) {
    const main = qs(".app-main");
    if (main) {
      main.scrollTo({ top: 0, behavior: "auto" });
    }
    window.scrollTo({ top: 0, behavior: "auto" });
  }
}

function setupAccessibility() {
  const nav = qs("#main-nav");
  if (nav) {
    nav.setAttribute("role", "tablist");
  }
  const financeNav = qs(".subtab-nav");
  if (financeNav) {
    financeNav.setAttribute("role", "tablist");
    qsa(".subtab-btn, .task-subtab-btn, .expense-subtab-btn, .gasto-pane-btn").forEach((button) => {
      button.setAttribute("role", "tab");
    });
  }
  qsa(".form-row").forEach((row) => {
    const label = row.querySelector("label");
    const field = row.querySelector("input, select, textarea");
    if (label && field && field.id && !label.getAttribute("for")) {
      label.setAttribute("for", field.id);
    }
  });
}

function setupBackToTop() {
  const button = qs("#back-to-top");
  if (!button) return;
  const toggleVisibility = () => {
    button.classList.toggle("hidden", window.scrollY < 360);
  };
  window.addEventListener("scroll", toggleVisibility, { passive: true });
  button.addEventListener("click", () => {
    window.scrollTo({ top: 0, behavior: "smooth" });
  });
  toggleVisibility();
}

function setupAutoSaveToggle() {
  const toggle = qs("#autosave-toggle");
  if (!toggle) return;
  uiState.autoSaveEnabled = localStorage.getItem("homie-autosave-enabled") !== "0";
  toggle.checked = uiState.autoSaveEnabled;
  toggle.addEventListener("change", async () => {
    uiState.autoSaveEnabled = toggle.checked;
    localStorage.setItem("homie-autosave-enabled", toggle.checked ? "1" : "0");
    if (toggle.checked) await saveNowV2();
    else updateSaveStatusV2();
  });
}

function persistEncryptedEnvelope() {
  if (!securityState.envelope) return;
  localStorage.setItem(STORAGE_ENCRYPTED_KEY, JSON.stringify(securityState.envelope));
  if (envelopeSnapshotV2) persistedSnapshotV2 = envelopeSnapshotV2;
  updateSaveStatusV2();
}

async function syncEnvelopeDataFromState() {
  if (!securityState.unlocked || !securityState.envelope || !securityState.dekKey) return;
  const snapshot = JSON.stringify(state);
  const envelope = securityState.envelope;
  const key = securityState.dekKey;
  const userId = securityState.currentUser?.userId || "";
  const operation = saveQueueV2.catch(() => {}).then(async () => {
    const snapshotState = JSON.parse(snapshot);
    const encrypted = await encryptJSONWithKey(snapshotState, key);
    if (envelope !== securityState.envelope || key !== securityState.dekKey) return;
    envelope.schemaVersion = 10; // Envelope format; state has its own schema version.
    envelope.format = "HOMIE_ENCRYPTED_V1";
    envelope.meta = {...(envelope.meta || {}), updatedAt:nowISO(), updatedByUserId:userId, homeName:snapshotState.household?.name || "Homie"};
    envelope.users = snapshotState.users.map(user => ({userId:user.id, displayName:user.name, role:String(user.role || "roommate").toLowerCase()}));
    envelope.data = {alg:"AES-GCM", ivB64:encrypted.ivB64, ciphertextB64:encrypted.ciphertextB64};
    envelopeSnapshotV2 = snapshot;
  });
  saveQueueV2 = operation;
  return operation;
}

async function persistIfEnabled() {
  updateSaveStatusV2();
  if (!uiState.autoSaveEnabled || !securityState.unlocked) return;
  clearTimeout(saveTimerV2);
  saveTimerV2 = setTimeout(() => saveNowV2(), 250);
}

function setupCalendarControls() {
  ["#roommate-focus"].forEach((selector) => {
    const focusSelect = qs(selector);
    if (!focusSelect) return;
    focusSelect.addEventListener("change", () => {
      activeRoommateId = focusSelect.value;
      renderResponsibilities();
      renderRoommateTasks();
      renderCalendar();
      renderAgendaDay();
    });
  });

  const agendaInput = qs("#agenda-date");
  if (agendaInput) {
    agendaInput.addEventListener("change", () => {
      setAgendaDate(agendaInput.value);
    });
  }

  const calendarGrid = qs("#calendar-grid");
  if (calendarGrid) {
    calendarGrid.addEventListener("click", (event) => {
      const actionBtn = event.target.closest("button[data-action]");
      if (actionBtn) {
        const { action, id, date } = actionBtn.dataset;
        if (action === "open-task-detail") {
          openTaskDetailModal(id, actionBtn.dataset.date);
          return;
        }
        if (action === "new-task-on-date") {
          openTaskCreatePanel(date || todayISO());
          return;
        }
        if (action === "view-day") {
          setAgendaDate(date || todayISO());
          setCalendarPanel("day");
          return;
        }
      }
      const cell = event.target.closest(".calendar-cell[data-date]");
      if (!cell) return;
      const date = cell.dataset.date;
      if (date) {
        setAgendaDate(date);
      }
    });
  }

  const prevBtn = qs("#calendar-prev");
  const nextBtn = qs("#calendar-next");
  if (prevBtn) {
    prevBtn.addEventListener("click", () => {
      shiftCalendarRange(-1);
      renderCalendar();
      renderAgendaDay();
    });
  }
  if (nextBtn) {
    nextBtn.addEventListener("click", () => {
      shiftCalendarRange(1);
      renderCalendar();
      renderAgendaDay();
    });
  }

  const viewMap = [
    { selector: "#calendar-view-month", panel: "calendar" },
    { selector: "#calendar-view-day", panel: "day" }
  ];
  viewMap.forEach((entry) => {
    const btn = qs(entry.selector);
    if (!btn) return;
    btn.addEventListener("click", () => {
      setCalendarPanel(entry.panel);
      renderCalendar();
      renderAgendaDay();
    });
  });
}

function setupDataSource() {
  const dataSourceSelect = qs("#data-source");
  const cloudPanel = qs("#cloud-stub");
  if (!dataSourceSelect || !cloudPanel) return;

  const updateUI = () => {
    const value = dataSourceSelect.value;
    cloudPanel.classList.toggle("hidden", value !== "cloud");
    state.dataSource = { type: value };
  };

  dataSourceSelect.addEventListener("change", updateUI);
  updateUI();

  const connectBtn = qs("#cloud-connect");
  const saveBtn = qs("#cloud-save");
  const loadBtn = qs("#cloud-load");
  if (connectBtn) {
    connectBtn.addEventListener("click", () => loadFromCloud());
  }
  if (saveBtn) {
    saveBtn.addEventListener("click", () => saveToCloud());
  }
  if (loadBtn) {
    loadBtn.addEventListener("click", () => loadFromCloud());
  }
}

function setupRoleControls() {
  const roleSelect = qs("#roommate-role");
  const customRow = qs("#roommate-role-custom-row");
  const customInput = qs("#roommate-role-custom");
  if (!roleSelect || !customRow || !customInput) return;

  roleSelect.addEventListener("change", () => syncRoleControlsUI());
  const autoPass = qs("#roommate-pass-auto");
  if (autoPass) {
    autoPass.addEventListener("change", () => syncRoommatePasswordUI());
  }
  syncRoleControlsUI();
  syncRoommatePasswordUI();
}

function setupTaskFrequencyControls() {
  const frequencySelect = qs("#task-frequency");
  if (!frequencySelect) return;
  frequencySelect.addEventListener("change", () => syncTaskFrequencyUI());
  qsa("#task-custom-days-row input[data-custom-day]").forEach((input) => {
    input.addEventListener("change", () => {
      const interval = qs("#task-custom-interval");
      if (interval) interval.dispatchEvent(new Event("input", { bubbles: true }));
    });
  });
  syncTaskFrequencyUI();

  const detailFrequencySelect = qs("#task-detail-frequency");
  if (detailFrequencySelect) {
    detailFrequencySelect.addEventListener("change", () => syncTaskDetailFrequencyUI());
  }
  qsa("#task-detail-custom-days-row input[data-task-detail-custom-day]").forEach((input) => {
    input.addEventListener("change", () => {
      const interval = qs("#task-detail-custom-interval");
      if (interval) interval.dispatchEvent(new Event("input", { bubbles: true }));
    });
  });
  syncTaskDetailFrequencyUI();
}

function setupFinanceControls() {
  const monthInput = qs("#budget-month");
  if (monthInput) {
    monthInput.addEventListener("change", () => {
      financeState.budgetMonth = monthInput.value || financeState.budgetMonth;
      const range = getMonthDateRange(financeState.budgetMonth);
      if (qs("#budget-start-date") && !qs("#budget-start-date").value) qs("#budget-start-date").value = range.start;
      if (qs("#budget-end-date") && !qs("#budget-end-date").value) qs("#budget-end-date").value = range.end;
      renderBudgets();
      renderExpenses();
      renderFinanceDashboard();
    });
  }

  const periodInput = qs("#finance-period");
  const anchorInput = qs("#finance-anchor-date");
  const scopeInput = qs("#finance-scope");
  const personInput = qs("#finance-person");
  if (periodInput) {
    periodInput.addEventListener("change", () => {
      financeState.period = periodInput.value || "month";
      renderFinanceDashboard();
    });
  }
  if (anchorInput) {
    anchorInput.addEventListener("change", () => {
      financeState.anchorDate = anchorInput.value || todayISO();
      renderFinanceDashboard();
    });
  }
  if (scopeInput) {
    scopeInput.addEventListener("change", () => {
      financeState.scope = scopeInput.value || "all";
      if (financeState.scope !== "personal") {
        financeState.personId = "";
      }
      renderFinanceDashboard();
    });
  }
  if (personInput) {
    personInput.addEventListener("change", () => {
      financeState.personId = personInput.value;
      renderFinanceDashboard();
    });
  }
  ["#budget-scope", "#expense-scope", "#income-scope"].forEach((selector) => {
    const select = qs(selector);
    if (select) {
      select.addEventListener("change", syncFinanceScopeFields);
    }
  });
  syncFinanceScopeFields();

  const expensesFilter = qs("#expenses-filter");
  if (expensesFilter) {
    expensesFilter.addEventListener("change", () => {
      renderExpenses();
    });
  }
  const expensesSearch = qs("#expenses-search");
  if (expensesSearch) {
    expensesSearch.addEventListener("input", () => {
      renderExpenses();
    });
  }

  const splitSelect = qs("#shared-expense-split");
  if (splitSelect) {
    splitSelect.addEventListener("change", () => {
      syncSharedExpenseControlsUI();
      renderSharedExpenseCustomSplits(getSharedExpenseCustomSplitValues());
    });
  }

  const scheduleSelect = qs("#shared-expense-schedule");
  if (scheduleSelect) {
    scheduleSelect.addEventListener("change", () => syncSharedExpenseControlsUI());
  }

  const serviceShared = qs("#service-shared");
  const serviceDivision = qs("#service-division-mode");
  const recurringKind = qs("#service-recurring-kind");
  const recurrenceInput = qs("#service-recurrence");
  const amountTypeInput = qs("#service-amount-type");
  const contributionEnabledInput = qs("#service-contribution-enabled");
  const equalSplitInput = qs("#service-equal-split");
  if (serviceShared) {
    serviceShared.addEventListener("change", () => {
      syncServiceControlsUI();
      renderServiceParticipantsInputs();
    });
  }
  if (serviceDivision) {
    serviceDivision.addEventListener("change", () => {
      syncServiceControlsUI();
      renderServiceParticipantsInputs();
    });
  }
  if (recurringKind) {
    recurringKind.addEventListener("change", () => {
      syncServiceClassificationUI();
    });
  }
  if (amountTypeInput) {
    amountTypeInput.addEventListener("change", () => {
      syncServiceControlsUI();
      updateServicePlanHint();
    });
  }
  if (equalSplitInput) {
    equalSplitInput.addEventListener("change", () => {
      if (!equalSplitInput.checked) return;
      const enabledInputs = qsa("#service-participants input[data-kind='enabled']").filter((input) => input.checked);
      const users = enabledInputs.length || 1;
      const base = Number((100 / users).toFixed(1));
      let consumed = 0;
      const percentInputs = enabledInputs
        .map((input) => qs(`#service-participants input[data-kind='percent'][data-roommate='${input.dataset.roommate}']`))
        .filter(Boolean);
      qsa("#service-participants input[data-kind='percent']").forEach((input) => {
        if (!percentInputs.includes(input)) {
          input.value = "0";
        }
      });
      percentInputs.forEach((input, index, arr) => {
        const value = index === arr.length - 1 ? Number((100 - consumed).toFixed(1)) : base;
        input.value = String(value);
        consumed += value;
      });
      syncAmountsFromPercentages();
      updateServicePercentageStatus();
    });
  }
  const serviceAmountInput = qs("#service-amount");
  if (serviceAmountInput) {
    serviceAmountInput.addEventListener("input", () => {
      syncAmountsFromPercentages();
      updateServicePercentageStatus();
      updateServicePlanHint();
    });
  }
  if (recurrenceInput) {
    recurrenceInput.addEventListener("change", () => {
      updateServicePlanHint();
    });
  }
  if (contributionEnabledInput) {
    contributionEnabledInput.addEventListener("change", () => {
      syncServiceControlsUI();
      updateServicePlanHint();
    });
  }
  const variableAmountInput = qs("#service-variable-amount");
  if (variableAmountInput) {
    variableAmountInput.addEventListener("input", () => {
      updateServicePlanHint();
    });
  }
  const categoryToggle = qs("#service-add-category-toggle");
  const categoryRow = qs("#service-category-create-row");
  const categorySave = qs("#service-category-save");
  if (categoryToggle && categoryRow) {
    categoryToggle.addEventListener("click", () => {
      categoryRow.classList.toggle("hidden");
    });
  }
  if (categorySave) {
    categorySave.addEventListener("click", () => {
      const input = qs("#service-category-new");
      const value = String(input?.value || "").trim();
      if (!value) return;
      if (!Array.isArray(state.categories)) state.categories = [];
      if (!state.categories.some((item) => normalizeNameKey(item) === normalizeNameKey(value))) {
        state.categories.push(value);
      }
      if (input) input.value = "";
      renderAll();
      const categorySelect = qs("#service-category");
      if (categorySelect) categorySelect.value = value;
      showToast("Guardado ✅");
    });
  }
  syncServiceControlsUI();
  syncServiceClassificationUI();
  updateServicePlanHint();
}

function setupFinanceSubtabs() {
  const buttons = qsa(".subtab-btn[data-finance-tab]");
  if (buttons.length === 0) return;
  const activate = (tab) => {
    buttons.forEach((button) => {
      const active = button.dataset.financeTab === tab;
      button.classList.toggle("active", active);
      button.setAttribute("aria-selected", active ? "true" : "false");
    });
    qsa(".finance-view").forEach((view) => {
      view.classList.toggle("active", view.dataset.financeView === tab);
    });
    setSectionHint("#finance-section-hint", {
      summary: "Revisá el balance y las alertas del periodo que elijás.",
      expenses: "Registrá gastos, seguí abonos y organizá presupuestos y metas.",
      entries: "Anotá ingresos para tener una visión completa de tu dinero."
    }, tab);
  };
  buttons.forEach((button) => {
    button.addEventListener("click", () => activate(button.dataset.financeTab));
  });
  const nav = qs(".subtab-nav");
  if (nav) {
    nav.addEventListener("keydown", (event) => {
      const keys = ["ArrowLeft", "ArrowRight", "Home", "End"];
      if (!keys.includes(event.key)) return;
      event.preventDefault();
      const current = document.activeElement;
      const index = buttons.indexOf(current);
      if (index < 0) return;
      let nextIndex = index;
      if (event.key === "ArrowRight") nextIndex = (index + 1) % buttons.length;
      if (event.key === "ArrowLeft") nextIndex = (index - 1 + buttons.length) % buttons.length;
      if (event.key === "Home") nextIndex = 0;
      if (event.key === "End") nextIndex = buttons.length - 1;
      buttons[nextIndex].focus();
      activate(buttons[nextIndex].dataset.financeTab);
    });
  }
  activate("summary");
}

function setupTasksSubtabs() {
  const buttons = qsa(".task-subtab-btn[data-task-tab]");
  if (buttons.length === 0) return;
  const activate = (tab) => {
    activeTasksView = tab;
    buttons.forEach((button) => {
      const isActive = button.dataset.taskTab === tab;
      button.classList.toggle("active", isActive);
      button.setAttribute("aria-selected", isActive ? "true" : "false");
    });
    qsa(".tasks-view").forEach((view) => {
      view.classList.toggle("active", view.dataset.tasksView === tab);
    });
    setSectionHint("#tasks-section-hint", {
      calendar: "Mirá qué toca hoy y qué viene en los próximos días.",
      operativas: "Creá, asigná y completá las tareas del hogar.",
      projects: "Agrupá tareas que forman parte de un objetivo más grande.",
      responsibilities: "Definí compromisos recurrentes y quién se encarga.",
      plants: "Llevá el cuidado de plantas y mascotas en un mismo lugar.",
      inventory: "Controlá lo que hay en casa y prepará las compras."
    }, tab);
  };
  buttons.forEach((button) => {
    button.addEventListener("click", () => activate(button.dataset.taskTab));
  });
  activate(activeTasksView || "operativas");
}

function setupRoommateSubtabs() {
  const buttons = qsa(".roommate-subtab-btn[data-roommate-tab]");
  if (buttons.length === 0) return;
  const activate = (tab) => {
    activeRoommateView = tab;
    buttons.forEach((button) => {
      const isActive = button.dataset.roommateTab === tab;
      button.classList.toggle("active", isActive);
      button.setAttribute("aria-selected", isActive ? "true" : "false");
    });
    qsa(".roommate-view").forEach((view) => {
      view.classList.toggle("active", view.dataset.roommateView === tab);
    });
  };
  buttons.forEach((button) => {
    button.addEventListener("click", () => activate(button.dataset.roommateTab));
  });
  activate(activeRoommateView || "profiles");
}

function setupConfigSubtabs() {
  const buttons = qsa(".config-subtab-btn[data-config-tab]");
  if (buttons.length === 0) return;
  const activate = (tab) => {
    activeConfigView = tab;
    buttons.forEach((button) => {
      const isActive = button.dataset.configTab === tab;
      button.classList.toggle("active", isActive);
      button.setAttribute("aria-selected", isActive ? "true" : "false");
    });
    qsa(".config-view").forEach((view) => {
      view.classList.toggle("active", view.dataset.configView === tab);
    });
    setSectionHint("#config-section-hint", {
      general: "Consultá tu sesión, descargá tu Homie y elegí la moneda.",
      profiles: "Sumá personas al hogar y asigná responsabilidades.",
      privacy: "Administrá claves, permisos y guardado en este navegador.",
      help: "Conocé cómo funciona Hom.ie y dónde encontrar cada herramienta."
    }, tab);
  };
  buttons.forEach((button) => {
    button.addEventListener("click", () => activate(button.dataset.configTab));
  });
  activate(activeConfigView || "general");
}

function setupSettingsControls() {
  const saveBtn = qs("#settings-apply-btn");
  if (saveBtn) {
    saveBtn.addEventListener("click", () => {
      const currency = qs("#settings-currency")?.value || state.household.currency;
      state.household = {
        ...state.household,
        currency
      };
      addAuditLog("UPDATE_DATA", "household", securityState.envelope?.houseId || "", "Ajustes del Homie actualizados.");
      renderAll();
      showToast("Guardado ✅");
    });
  }

  const changeHomeNameBtn = qs("#homie-name-change-btn");
  if (changeHomeNameBtn) {
    changeHomeNameBtn.addEventListener("click", () => {
      const currentName = state.household?.name || securityState.envelope?.meta?.homeName || "Homie";
      const homeName = (prompt("Nuevo nombre del Homie:", currentName) || "").trim();
      if (!homeName) return;
      state.household = {
        ...state.household,
        name: homeName
      };
      addAuditLog("UPDATE_DATA", "household", securityState.envelope?.houseId || "", "Nombre del Homie actualizado.");
      renderAll();
      showToast("Guardado ✅");
    });
  }
}

function setupFinanceExpenseSubtabs() {
  const buttons = qsa(".expense-subtab-btn[data-expense-tab]");
  const panes = qsa(".expense-pane");
  if (buttons.length > 0) {
    buttons.forEach((button) => {
      button.addEventListener("click", () => activateFinanceExpenseView(button.dataset.expenseTab));
    });
    activateFinanceExpenseView(activeFinanceExpenseView || "general");
  }

  const paneButtons = qsa(".gasto-pane-btn[data-gasto-pane]");
  const paneViews = qsa(".gasto-pane");
  if (paneButtons.length > 0) {
    const activatePane = (pane) => {
      activeExpensePane = pane;
      paneButtons.forEach((button) => {
        const isActive = button.dataset.gastoPane === pane;
        button.classList.toggle("active", isActive);
        button.setAttribute("aria-selected", isActive ? "true" : "false");
      });
      paneViews.forEach((view) => {
        view.classList.toggle("active", view.dataset.gastoPaneView === pane);
      });
    };
    paneButtons.forEach((button) => {
      button.addEventListener("click", () => activatePane(button.dataset.gastoPane));
    });
    activatePane(activeExpensePane || "items");
  }
}

function activateFinanceExpenseView(tab) {
  const targetTab = tab || "general";
  activeFinanceExpenseView = targetTab;
  qsa(".expense-subtab-btn[data-expense-tab]").forEach((button) => {
    const isActive = button.dataset.expenseTab === targetTab;
    button.classList.toggle("active", isActive);
    button.setAttribute("aria-selected", isActive ? "true" : "false");
  });
  qsa(".expense-pane").forEach((pane) => {
    pane.classList.toggle("active", pane.dataset.expenseView === targetTab);
  });
  setSectionHint("#expense-section-hint", {
    general: "Añadí gastos únicos o recurrentes y consultá los movimientos.",
    search: "Encontrá gastos registrados con filtros.",
    abonos: "Registrá pagos parciales y consultá lo que falta.",
    budgets: "Definí límites para planear tus gastos.",
    goals: "Guardá un objetivo de ahorro y seguí tu avance."
  }, targetTab);
}

function setupNotesSubtabs() {
  const buttons = qsa(".notes-subtab-btn[data-notes-tab]");
  if (buttons.length === 0) return;
  buttons.forEach((button) => {
    button.addEventListener("click", () => activateNotesView(button.dataset.notesTab));
  });
  activateNotesView(activeNotesView || "list");
}

function activateNotesView(tab) {
  const targetTab = tab || "list";
  activeNotesView = targetTab;
  qsa(".notes-subtab-btn[data-notes-tab]").forEach((button) => {
    const isActive = button.dataset.notesTab === targetTab;
    button.classList.toggle("active", isActive);
    button.setAttribute("aria-selected", isActive ? "true" : "false");
  });
  qsa(".notes-pane").forEach((pane) => {
    pane.classList.toggle("active", pane.dataset.notesView === targetTab);
  });
  setSectionHint("#notes-section-hint", {
    list: "Consultá las notas del hogar y fijá las más importantes.",
    create: "Escribí una nota y elegí con quién compartirla."
  }, targetTab);
}

function mountTaskEmbeddedModules() {
  const inventorySection = qs("#section-inventory");
  const plantsSection = qs("#section-plants");
  const inventorySlot = qs("#tasks-inventory-slot");
  const plantsSlot = qs("#tasks-plants-slot");
  if (inventorySection && inventorySlot && !inventorySlot.dataset.mounted) {
    inventorySlot.append(...Array.from(inventorySection.children));
    inventorySlot.dataset.mounted = "1";
    inventorySection.classList.add("hidden");
  }
  if (plantsSection && plantsSlot && !plantsSlot.dataset.mounted) {
    plantsSlot.append(...Array.from(plantsSection.children));
    plantsSlot.dataset.mounted = "1";
    plantsSection.classList.add("hidden");
  }
}

function syncFinanceScopeFields() {
  const map = [
    { scope: "#budget-scope", rowLabel: "Persona (si es personal)", owner: "#budget-owner" },
    { scope: "#expense-scope", rowLabel: "Persona (si es personal)", owner: "#expense-owner" },
    { scope: "#income-scope", rowLabel: "Persona (si es personal)", owner: "#income-owner" }
  ];
  map.forEach((item) => {
    const scope = qs(item.scope);
    const owner = qs(item.owner);
    if (!scope || !owner) return;
    const row = owner.closest(".form-row");
    const isPersonal = scope.value === "personal";
    if (row) {
      row.classList.toggle("hidden", !isPersonal);
    }
    if (!isPersonal) {
      owner.value = "";
    }
  });
}

function syncRoleControlsUI() {
  const roleSelect = qs("#roommate-role");
  const customRow = qs("#roommate-role-custom-row");
  const customInput = qs("#roommate-role-custom");
  if (!roleSelect || !customRow || !customInput) return;
  const editingId = qs("#roommate-id")?.value.trim() || "";
  const ownerOption = roleSelect.querySelector("option[value='Owner']");
  if (ownerOption) {
    ownerOption.disabled = hasOwnerExcept(editingId);
  }
  if (ownerOption && ownerOption.disabled && roleSelect.value === "Owner") {
    roleSelect.value = "Roommate";
  }
  const isCustom = roleSelect.value === "Custom";
  customRow.classList.toggle("hidden", !isCustom);
  if (!isCustom) {
    customInput.value = "";
  }
  syncRoommatePasswordUI();
}

function syncRoommatePasswordUI() {
  const editingId = qs("#roommate-id")?.value.trim() || "";
  const passSection = qs("#roommate-pass-section");
  const autoPass = qs("#roommate-pass-auto");
  const passInput = qs("#roommate-pass");
  const passConfirmInput = qs("#roommate-pass-confirm");
  const showPass = !editingId;
  if (passSection) {
    passSection.classList.toggle("hidden", !showPass);
  }
  if (!showPass) {
    if (autoPass) autoPass.checked = false;
    if (passInput) passInput.value = "";
    if (passConfirmInput) passConfirmInput.value = "";
  }
  const useAutoPass = Boolean(autoPass?.checked);
  if (passInput) passInput.disabled = useAutoPass || !showPass;
  if (passConfirmInput) passConfirmInput.disabled = useAutoPass || !showPass;
}

function syncTaskFrequencyUI() {
  const frequency = qs("#task-frequency")?.value || "once";
  const daysRow = qs("#task-custom-days-row");
  const intervalRow = qs("#task-custom-interval-row");
  const showDays = frequency === "custom" || frequency === "weekly" || frequency === "biweekly";
  const showInterval = frequency === "custom";
  if (daysRow) daysRow.classList.toggle("hidden", !showDays);
  if (intervalRow) intervalRow.classList.toggle("hidden", !showInterval);
}

function syncTaskDetailFrequencyUI() {
  const frequency = qs("#task-detail-frequency")?.value || "none";
  const daysRow = qs("#task-detail-custom-days-row");
  const intervalRow = qs("#task-detail-custom-interval-row");
  const showDays = frequency === "custom" || frequency === "weekly" || frequency === "biweekly";
  const showInterval = frequency === "custom";
  if (daysRow) daysRow.classList.toggle("hidden", !showDays);
  if (intervalRow) intervalRow.classList.toggle("hidden", !showInterval);
}

function syncTaskDateTimes(prefix) {
  const allDayInput = qs(`#${prefix}-all-day`);
  const startDateInput = qs(`#${prefix}-start-date`);
  const startTimeInput = qs(`#${prefix}-start-time`);
  const endDateInput = qs(`#${prefix}-end-date`);
  const endTimeInput = qs(`#${prefix}-end-time`);
  if (!allDayInput || !startDateInput || !endDateInput || !startTimeInput || !endTimeInput) return;

  const toggleTime = () => {
    const isAllDay = allDayInput.checked;
    startTimeInput.disabled = isAllDay;
    endTimeInput.disabled = isAllDay;
    if (isAllDay) {
      startTimeInput.value = "";
      endTimeInput.value = "";
    } else {
      if (!startTimeInput.value) startTimeInput.value = "09:00";
      if (!endTimeInput.value) endTimeInput.value = "09:30";
    }
  };

  const syncEnd = () => {
    const sDate = startDateInput.value || todayISO();
    const eDate = endDateInput.value || sDate;
    const startIso = allDayInput.checked
      ? normalizeDayStartIso(sDate)
      : toIsoDateTime(sDate, startTimeInput.value || "09:00");
    const rawEnd = allDayInput.checked
      ? normalizeDayStartIso(eDate)
      : toIsoDateTime(eDate, endTimeInput.value || "09:30");
    const fixedEnd = ensureEndAfterStart(startIso, rawEnd);
    endDateInput.value = isoToDate(fixedEnd);
    if (!allDayInput.checked) {
      endTimeInput.value = isoToTime(fixedEnd) || "09:30";
    }
  };

  allDayInput.addEventListener("change", () => {
    toggleTime();
    syncEnd();
  });
  [startDateInput, startTimeInput, endDateInput, endTimeInput].forEach((input) => {
    input.addEventListener("change", syncEnd);
    input.addEventListener("input", syncEnd);
  });
  toggleTime();
}

function getTaskCategoryOptions() {
  return (state.taskCategories || []).map((item) => ({
    value: item.id,
    label: `${item.icon || "🏷️"} ${item.name}`
  }));
}

function ensureTaskCategory(name, icon = "") {
  const normalized = normalizeNameKey(name);
  if (!normalized) return null;
  let existing = (state.taskCategories || []).find((item) => normalizeNameKey(item.name) === normalized);
  if (existing) return existing;
  existing = normalizeTaskCategory({
    id: generateId("tc"),
    name: String(name).trim(),
    icon: icon || suggestCategoryIcon(name),
    createdAt: nowISO()
  });
  if (!Array.isArray(state.taskCategories)) {
    state.taskCategories = [];
  }
  state.taskCategories.push(existing);
  return existing;
}

function syncSharedExpenseControlsUI() {
  const splitSelect = qs("#shared-expense-split");
  const customRow = qs("#shared-expense-custom-row");
  const scheduleSelect = qs("#shared-expense-schedule");
  const singleRow = qs("#shared-expense-single-row");
  const twoRow = qs("#shared-expense-two-row");

  if (splitSelect && customRow) {
    customRow.classList.toggle("hidden", splitSelect.value !== "custom");
  }

  if (scheduleSelect && singleRow && twoRow) {
    const isTwoPart = scheduleSelect.value === "two-part";
    singleRow.classList.toggle("hidden", isTwoPart);
    twoRow.classList.toggle("hidden", !isTwoPart);
  }
}

function syncServiceControlsUI() {
  const isShared = qs("#service-shared")?.checked;
  const divisionRow = qs("#service-division-row");
  const participantsRow = qs("#service-participants-row");
  const divisionMode = qs("#service-division-mode")?.value || "payer-only";
  const amountType = qs("#service-amount-type")?.value || "fixed";
  const variableRow = qs("#service-variable-row");
  const contributionRow = qs("#service-contribution-row");
  if (divisionRow) {
    divisionRow.classList.toggle("hidden", !isShared);
  }
  if (participantsRow) {
    const needsParticipants = isShared && (divisionMode === "fixed" || divisionMode === "percentage");
    participantsRow.classList.toggle("hidden", !needsParticipants);
  }
  if (variableRow) {
    variableRow.classList.toggle("hidden", amountType !== "variable");
  }
  if (contributionRow) {
    contributionRow.classList.toggle("hidden", !qs("#service-contribution-enabled")?.checked);
  }
  syncServiceClassificationUI();
}

function syncServiceClassificationUI() {
  const recurrenceKind = qs("#service-recurring-kind")?.value || "recurrente";
  const amountTypeInput = qs("#service-amount-type");
  const amountTypeRow = qs("#service-amount-type-row");
  const dueDayRow = qs("#service-due-day")?.closest(".form-row");
  const recurrenceRow = qs("#service-recurrence")?.closest(".form-row");
  const expenseDateRow = qs("#service-expense-date")?.closest(".form-row");
  const variableRow = qs("#service-variable-row");
  const contributionEnabledInput = qs("#service-contribution-enabled");
  const contributionRow = qs("#service-contribution-row");
  const isRecurrente = recurrenceKind === "recurrente";
  if (!isRecurrente && amountTypeInput) amountTypeInput.value = "fixed";
  if (!isRecurrente && contributionEnabledInput) contributionEnabledInput.checked = false;
  if (amountTypeRow) amountTypeRow.classList.toggle("hidden", !isRecurrente);
  if (dueDayRow) dueDayRow.classList.toggle("hidden", !isRecurrente);
  if (recurrenceRow) recurrenceRow.classList.toggle("hidden", !isRecurrente);
  if (expenseDateRow) expenseDateRow.classList.toggle("hidden", isRecurrente);
  if (variableRow) {
    variableRow.classList.toggle("hidden", !isRecurrente || amountTypeInput?.value !== "variable");
  }
  if (contributionRow) {
    contributionRow.classList.toggle("hidden", !isRecurrente || !contributionEnabledInput?.checked);
  }
}

function populateServiceForm(service) {
  if (!service) return;
  qs("#service-id").value = service.id;
  qs("#service-name").value = service.name;
  if (qs("#service-description")) qs("#service-description").value = service.description || "";
  if (qs("#service-scope")) qs("#service-scope").value = service.scope || "household";
  qs("#service-amount").value = service.estimatedAmount || 0;
  if (qs("#service-category")) qs("#service-category").value = service.category || (service.isService !== false ? "Servicios" : "");
  if (qs("#service-recurring-kind")) qs("#service-recurring-kind").value = service.frecuenciaGasto || "recurrente";
  if (qs("#service-expense-date")) qs("#service-expense-date").value = service.expenseDate || "";
  qs("#service-due-day").value = service.dueDay || "";
  qs("#service-payer").value = service.payerId || "";
  qs("#service-amount-type").value = service.tipoMonto || "fixed";
  const currentMonth = monthKeyFromDate(todayISO());
  qs("#service-variable-month").value = currentMonth;
  qs("#service-variable-amount").value = getServiceAmountForMonth(service, currentMonth) || "";
  qs("#service-shared").checked = Boolean(service.esCompartido);
  qs("#service-division-mode").value = service.reglaDivision || service.splitType || "payer-only";
  qs("#service-recurrence").value = service.recurrence || "monthly";
  if (qs("#service-contribution-enabled")) qs("#service-contribution-enabled").checked = Boolean(service.contributionPlan?.enabled);
  if (qs("#service-contribution-frequency")) qs("#service-contribution-frequency").value = service.contributionPlan?.frequency || "biweekly";
  syncServiceControlsUI();
  const participantValues = {};
  (service.participants || []).forEach((participant) => {
    const id = participant.roommateId || participant.userId || "";
    if (!id) return;
    participantValues[id] = {
      percent: Number(participant.porcentaje || participant.percentage || 0) || 0,
      amount: Number(participant.montoFijo || participant.amount || 0) || 0,
      enabled: participant.enabled !== false
    };
  });
  renderServiceParticipantsInputs(participantValues);
  updateServicePlanHint();
}

function deleteUnifiedGasto(kind, rawId) {
  if (kind === "servicio") {
    state.services = state.services.filter((service) => service.id !== rawId);
    state.abonos = getAbonos().filter((item) => !(item.targetType === "servicio" && item.targetId === rawId));
  } else if (kind === "shared") {
    state.sharedExpenses = state.sharedExpenses.filter((item) => item.id !== rawId);
    state.abonos = getAbonos().filter((item) => !(item.targetType === "gastoCompartido" && item.targetId === rawId));
  } else {
    state.expenses = state.expenses.filter((item) => item.id !== rawId);
    state.abonos = getAbonos().filter((item) => !(item.targetType === "gasto" && item.targetId === rawId));
  }
}

function getServiceParticipantValues() {
  const values = {};
  qsa("#service-participants [data-roommate][data-kind='percent']").forEach((input) => {
    const id = input.dataset.roommate;
    if (!values[id]) values[id] = { percent: 0, amount: 0, enabled: true };
    values[id].percent = Number(input.value) || 0;
  });
  qsa("#service-participants [data-roommate][data-kind='amount']").forEach((input) => {
    const id = input.dataset.roommate;
    if (!values[id]) values[id] = { percent: 0, amount: 0, enabled: true };
    values[id].amount = Number(input.value) || 0;
  });
  qsa("#service-participants [data-roommate][data-kind='enabled']").forEach((input) => {
    const id = input.dataset.roommate;
    if (!values[id]) values[id] = { percent: 0, amount: 0, enabled: true };
    values[id].enabled = Boolean(input.checked);
  });
  return values;
}

function renderServiceParticipantsInputs(existingValues) {
  const container = qs("#service-participants");
  const totalLabel = qs("#service-percentage-total");
  const totalAmount = Number(qs("#service-amount")?.value || 0);
  if (!container) return;
  const divisionMode = qs("#service-division-mode")?.value || "payer-only";
  const values = existingValues || getServiceParticipantValues();
  if (state.users.length === 0) {
    setSafeHTML(container, '<div class="muted">Agrega roommates para dividir.</div>');
    if (totalLabel) totalLabel.textContent = "";
    return;
  }
  setSafeHTML(container, state.users
    .map((user) => {
      const valueObj = values[user.id] && typeof values[user.id] === "object"
        ? values[user.id]
        : { percent: Number(values[user.id] || 0), amount: 0, enabled: true };
      const enabled = valueObj.enabled !== false;
      const percentage = Math.max(0, Math.min(100, Number(valueObj.percent || 0)));
      const amount = Number(valueObj.amount || 0) > 0
        ? Number(valueObj.amount || 0)
        : (totalAmount > 0 ? (totalAmount * percentage) / 100 : 0);
      return `
        <div class="participant-hybrid-row">
          <label class="check-item"><input type="checkbox" data-roommate="${escapeHTML(user.id)}" data-kind="enabled" ${enabled ? "checked" : ""} />=</label>
          <strong>${escapeHTML(user.name)}</strong>
          <input class="participant-slider" type="range" min="0" max="100" step="0.1" data-roommate="${escapeHTML(user.id)}" data-kind="percent" value="${percentage}" ${enabled ? "" : "disabled"} />
          <input type="number" step="0.01" min="0" data-roommate="${escapeHTML(user.id)}" data-kind="amount" value="${amount.toFixed(2)}" ${enabled ? "" : "disabled"} />
          <span class="muted-small"><span data-slider-value="${escapeHTML(user.id)}">${percentage.toFixed(1)}</span>%</span>
        </div>
      `;
    })
    .join(""));
  if (divisionMode === "fixed" || divisionMode === "percentage") {
    qsa("#service-participants input[data-kind='enabled']").forEach((toggle) => {
      toggle.addEventListener("change", () => {
        const userId = toggle.dataset.roommate;
        const percent = qs(`#service-participants input[data-kind='percent'][data-roommate='${userId}']`);
        const amount = qs(`#service-participants input[data-kind='amount'][data-roommate='${userId}']`);
        if (percent) percent.disabled = !toggle.checked;
        if (amount) amount.disabled = !toggle.checked;
        if (!toggle.checked) {
          if (percent) percent.value = "0";
          if (amount) amount.value = "0";
        }
        updateServicePercentageStatus();
      });
    });
    qsa("#service-participants input[data-kind='percent']").forEach((slider) => {
      slider.addEventListener("input", () => handleServicePercentageInput(slider));
    });
    qsa("#service-participants input[data-kind='amount']").forEach((amountInput) => {
      amountInput.addEventListener("input", () => handleServiceAmountInput(amountInput));
    });
    updateServicePercentageStatus();
  } else if (totalLabel) {
    totalLabel.textContent = "";
  }
}

function handleServicePercentageInput(changedSlider) {
  const sliders = qsa("#service-participants input[data-kind='percent']");
  let total = sliders.reduce((sum, slider) => sum + Number(slider.value || 0), 0);
  if (total > 100) {
    const overflow = total - 100;
    changedSlider.value = Math.max(0, Number(changedSlider.value || 0) - overflow);
  }
  syncAmountsFromPercentages();
  updateServicePercentageStatus();
}

function handleServiceAmountInput() {
  syncPercentagesFromAmounts();
  updateServicePercentageStatus();
}

function syncAmountsFromPercentages() {
  const totalAmount = Number(qs("#service-amount")?.value || 0);
  qsa("#service-participants input[data-kind='percent']").forEach((percentInput) => {
    const roommateId = percentInput.dataset.roommate;
    const amountInput = qs(`#service-participants input[data-kind='amount'][data-roommate='${roommateId}']`);
    const enabledInput = qs(`#service-participants input[data-kind='enabled'][data-roommate='${roommateId}']`);
    if (!amountInput) return;
    if (enabledInput && !enabledInput.checked) {
      amountInput.value = "0";
      return;
    }
    const amount = totalAmount > 0 ? (Number(percentInput.value || 0) * totalAmount) / 100 : 0;
    amountInput.value = amount.toFixed(2);
  });
}

function syncPercentagesFromAmounts() {
  const amountInputs = qsa("#service-participants input[data-kind='amount']").filter((input) => {
    const enabledInput = qs(`#service-participants input[data-kind='enabled'][data-roommate='${input.dataset.roommate}']`);
    return !enabledInput || enabledInput.checked;
  });
  const totalAmountInputs = amountInputs.reduce((sum, input) => sum + Number(input.value || 0), 0);
  if (totalAmountInputs <= 0) {
    qsa("#service-participants input[data-kind='percent']").forEach((input) => {
      const enabledInput = qs(`#service-participants input[data-kind='enabled'][data-roommate='${input.dataset.roommate}']`);
      if (!enabledInput || enabledInput.checked) {
        input.value = "0";
      }
    });
    return;
  }
  amountInputs.forEach((amountInput) => {
    const roommateId = amountInput.dataset.roommate;
    const percentInput = qs(`#service-participants input[data-kind='percent'][data-roommate='${roommateId}']`);
    if (!percentInput) return;
    percentInput.value = ((Number(amountInput.value || 0) / totalAmountInputs) * 100).toFixed(1);
  });
}

function updateServicePercentageStatus() {
  const totalLabel = qs("#service-percentage-total");
  const monthlyAmount = Number(qs("#service-amount")?.value || 0);
  const sliders = qsa("#service-participants input[data-kind='percent']").filter((input) => {
    const enabledInput = qs(`#service-participants input[data-kind='enabled'][data-roommate='${input.dataset.roommate}']`);
    return !enabledInput || enabledInput.checked;
  });
  const amounts = qsa("#service-participants input[data-kind='amount']").filter((input) => {
    const enabledInput = qs(`#service-participants input[data-kind='enabled'][data-roommate='${input.dataset.roommate}']`);
    return !enabledInput || enabledInput.checked;
  });
  let total = 0;
  sliders.forEach((slider) => {
    total += Number(slider.value || 0);
    const valueSpan = qs(`[data-slider-value="${slider.dataset.roommate}"]`);
    if (valueSpan) valueSpan.textContent = Number(slider.value || 0).toFixed(1);
  });
  const amountAssigned = amounts.reduce((sum, input) => sum + Number(input.value || 0), 0);
  const submit = qs("#service-form button[type='submit']");
  if (submit) {
    if (qs("#service-shared")?.checked) {
      submit.disabled = Math.abs(total - 100) > 0.05;
    } else {
      submit.disabled = false;
    }
  }
  if (!totalLabel) return;
  totalLabel.textContent = `Total asignado: ${total.toFixed(1)}% | ${formatAmount(amountAssigned)} de ${formatAmount(monthlyAmount)}`;
  totalLabel.style.color = Math.abs(total - 100) <= 0.05 ? "" : "var(--danger)";
}

function collectServiceParticipants() {
  const divisionMode = qs("#service-division-mode")?.value || "payer-only";
  const participants = [];
  if (divisionMode !== "fixed" && divisionMode !== "percentage") {
    return participants;
  }
  const percentInputs = qsa("#service-participants input[data-kind='percent']");
  percentInputs.forEach((input) => {
    const roommateId = input.dataset.roommate;
    const enabledInput = qs(`#service-participants input[data-kind='enabled'][data-roommate='${roommateId}']`);
    const enabled = enabledInput ? Boolean(enabledInput.checked) : true;
    const porcentaje = Number(input.value || 0);
    const amountInput = qs(`#service-participants input[data-kind='amount'][data-roommate='${roommateId}']`);
    const montoFijo = Number(amountInput?.value || 0);
    participants.push({ roommateId, enabled, porcentaje: enabled ? porcentaje : 0, montoFijo: enabled ? montoFijo : 0 });
  });
  return participants;
}

function updateServicePlanHint() {
  const hint = qs("#service-plan-hint");
  if (!hint) return;
  const amountType = qs("#service-amount-type")?.value || "fixed";
  const amount = amountType === "variable"
    ? Number(qs("#service-variable-amount")?.value || 0)
    : Number(qs("#service-amount")?.value || 0);
  const recurrence = qs("#service-recurrence")?.value || "monthly";
  if (amount <= 0) {
    hint.textContent = "Define un monto para ver cuota sugerida de abono.";
    return;
  }
  if (recurrence === "weekly") {
    hint.textContent = `Cuota sugerida semanal: ${formatAmount(amount / 4)}.`;
    return;
  }
  if (recurrence === "biweekly") {
    hint.textContent = `Cuota sugerida quincenal: ${formatAmount(amount / 2)}.`;
    return;
  }
  hint.textContent = `Cuota sugerida mensual: ${formatAmount(amount)}.`;
}

function updateCalendarTypeUI() {
  const typeSelect = qs("#calendar-type");
  const serviceRow = qs("#calendar-service-row");
  const taskRow = qs("#calendar-task-row");
  if (!typeSelect || !serviceRow || !taskRow) return;
  const isService = typeSelect.value === "service";
  const isTask = typeSelect.value === "task";
  serviceRow.classList.toggle("hidden", !isService);
  taskRow.classList.toggle("hidden", !isTask);
}

// Import/Export logic (encrypted)
function normalizeRole(roleValue) {
  const value = String(roleValue || "").trim().toLowerCase();
  if (!value) return "Roommate";
  return value.charAt(0).toUpperCase() + value.slice(1);
}

function normalizeRoleSlug(roleValue) {
  return String(roleValue || "roommate").trim().toLowerCase();
}

function isEncryptedEnvelope(payload) {
  return Boolean(
    payload
    && typeof payload === "object"
    && payload.format === "HOMIE_ENCRYPTED_V1"
    && payload.data
    && typeof payload.data === "object"
    && Array.isArray(payload.users)
    && Array.isArray(payload.keyrings)
  );
}

function normalizeEnvelope(payload) {
  if (!isEncryptedEnvelope(payload)) return null;
  return {
    schemaVersion: 10,
    format: "HOMIE_ENCRYPTED_V1",
    houseId: payload.houseId || randomId("house"),
    meta: {
      createdAt: payload.meta?.createdAt || nowISO(),
      updatedAt: payload.meta?.updatedAt || nowISO(),
      updatedByUserId: payload.meta?.updatedByUserId || ""
    },
    users: payload.users.map((user) => ({
      userId: user.userId,
      displayName: user.displayName || "Usuario",
      role: normalizeRoleSlug(user.role)
    })),
    keyrings: payload.keyrings
      .filter((item) => item && item.userId && item.kdf && item.wrap)
      .map((item) => ({
        userId: item.userId,
        kdf: {
          name: "PBKDF2",
          hash: "SHA-256",
          iterations: Number(item.kdf.iterations) || 150000,
          saltB64: item.kdf.saltB64
        },
        wrap: {
          alg: "AES-GCM",
          ivB64: item.wrap.ivB64,
          wrappedDEKB64: item.wrap.wrappedDEKB64
        }
      })),
    data: {
      alg: "AES-GCM",
      ivB64: payload.data.ivB64,
      ciphertextB64: payload.data.ciphertextB64
    }
  };
}

function parseLegacyPayload(jsonData) {
  if (!jsonData || typeof jsonData !== "object") return null;
  const candidateBase = jsonData.data && typeof jsonData.data === "object" ? jsonData.data : jsonData;
  const candidate = {
    ...candidateBase,
    schemaVersion: Number(candidateBase.schemaVersion) || Number(jsonData.schemaVersion) || 1
  };
  const hasBasics = Array.isArray(candidate.users)
    || Array.isArray(candidate.tasks)
    || Array.isArray(candidate.taskTemplates)
    || Array.isArray(candidate.inventory)
    || Array.isArray(candidate.services)
    || Array.isArray(candidate.notes);
  if (!hasBasics) return null;
  const migrated = migrateState(candidate);
  if (!migrated) return null;
  return {
    data: migrated,
    schemaVersion: Number(candidate.schemaVersion) || 1,
    exportedAt: jsonData.exportedAt || ""
  };
}

function persistLastSelectedUser(userId) {
  securityState.lastSelectedUserId = userId || "";
  localStorage.setItem(STORAGE_LAST_USER_KEY, securityState.lastSelectedUserId);
}

function getUnlockableUsers() {
  const envelope = securityState.envelope;
  if (!envelope || !Array.isArray(envelope.users)) return [];
  return envelope.users.filter((user) => envelope.keyrings.some((item) => item.userId === user.userId));
}

function getCurrentSessionUser() {
  if (!securityState.currentUser) return null;
  const role = normalizeRole(securityState.currentUser.role);
  return {
    userId: securityState.currentUser.userId,
    displayName: securityState.currentUser.displayName,
    role
  };
}

function isOwnerSession() {
  const user = getCurrentSessionUser();
  return Boolean(user && normalizeRoleSlug(user.role) === "owner");
}

function canManageAccess() {
  return isOwnerSession() || canPerform("general.manageRoommates");
}

function renderLegacySummary(data) {
  const summary = qs("#legacy-summary");
  if (!summary) return;
  if (!data) {
    setSafeHTML(summary, "");
    return;
  }
  setSafeHTML(summary, buildImportSummary(data)
    .map((item) => `
      <div class="list-row">
        <div class="row-meta">
          <strong>${escapeHTML(item.label)}</strong>
          <span class="muted">${item.value}</span>
        </div>
      </div>
    `)
    .join(""));
}

function refreshAccessUI() {
  const status = qs("#access-status");
  const sessionInfo = qs("#active-session-info");
  const ownerPanel = qs("#owner-key-panel");
  const nonOwnerPanel = qs("#non-owner-roommate-panel");
  const nonOwnerInfo = qs("#non-owner-roommate-info");
  const legacyPanel = qs("#legacy-convert-panel");
  const exportBtn = qs("#export-encrypted-btn");
  const unlockUserSelect = qs("#unlock-user");
  const manageUserSelect = qs("#manage-user-select");
  const logoutBtn = qs("#logout-homie-btn");
  const loadOtherBtn = qs("#load-other-homie-btn");
  const homeName = securityState.envelope?.meta?.homeName || state.household?.name || "Homie";
  const current = getCurrentSessionUser();

  if (unlockUserSelect) {
    const unlockable = getUnlockableUsers();
    const options = unlockable.map((user) => ({
      value: user.userId,
      label: `${user.displayName} (${normalizeRole(user.role)})`
    }));
    updateSelect("#unlock-user", options, "Selecciona usuario");
    const wanted = securityState.lastSelectedUserId || options[0]?.value || "";
    if (wanted && options.some((item) => item.value === wanted)) {
      unlockUserSelect.value = wanted;
    }
  }

  if (manageUserSelect) {
    const options = state.users.map((user) => ({
      value: user.id,
      label: `${user.name} (${user.role || "Roommate"})`
    }));
    updateSelect("#manage-user-select", options, "Selecciona usuario");
  }

  if (!securityState.envelope) {
    if (status) status.textContent = "Sin Homie cargado.";
    if (sessionInfo) sessionInfo.textContent = "Perfil activo: -";
    if (ownerPanel) ownerPanel.classList.add("hidden");
    if (nonOwnerPanel) nonOwnerPanel.classList.add("hidden");
    if (exportBtn) exportBtn.disabled = true;
    if (logoutBtn) logoutBtn.disabled = true;
    if (loadOtherBtn) loadOtherBtn.disabled = false;
    openAccessModal(uiState.welcomeIntroSeen ? "choice" : "intro");
  } else if (!securityState.unlocked) {
    if (status) status.textContent = `Homie cargado: ${homeName}`;
    if (sessionInfo) sessionInfo.textContent = "Sesión bloqueada";
    if (ownerPanel) ownerPanel.classList.add("hidden");
    if (nonOwnerPanel) nonOwnerPanel.classList.add("hidden");
    if (exportBtn) exportBtn.disabled = true;
    if (logoutBtn) logoutBtn.disabled = true;
    if (loadOtherBtn) loadOtherBtn.disabled = false;
    openAccessModal(uiState.welcomeIntroSeen ? "choice" : "intro");
  } else {
    if (status) status.textContent = `Homie cargado: ${homeName}`;
    if (sessionInfo) sessionInfo.textContent = `Perfil activo: ${current ? `${current.displayName} (${current.role})` : "-"}`;
    const accessAllowed = canManageAccess();
    if (ownerPanel) ownerPanel.classList.toggle("hidden", !accessAllowed);
    if (nonOwnerPanel) nonOwnerPanel.classList.toggle("hidden", accessAllowed);
    if (nonOwnerInfo && !accessAllowed) {
      setSafeHTML(nonOwnerInfo, `
        <div class="list-row">
          <div class="row-meta">
            <strong>${current ? current.displayName : "-"}</strong>
            <span class="muted">Rol: ${current ? current.role : "-"}</span>
            <span class="muted">Acceso limitado por permisos del perfil.</span>
          </div>
        </div>
      `);
    }
    if (exportBtn) exportBtn.disabled = !canPerform("data.importExport");
    if (logoutBtn) logoutBtn.disabled = false;
    if (loadOtherBtn) loadOtherBtn.disabled = false;
    uiState.forceWelcomeModal = false;
    hideAccessModal();
  }

  if (legacyPanel) {
    legacyPanel.classList.toggle("hidden", !securityState.legacyDraft);
  }
}

async function createEncryptedEnvelopeFromState(baseState, ownerUserId, ownerPassphrase) {
  const normalized = normalizeState({
    ...baseState,
    schemaVersion: defaultState.schemaVersion
  });
  const owner = normalized.users.find((user) => user.id === ownerUserId);
  if (!owner) {
    throw new Error("No se encontro el owner para crear la base.");
  }
  normalized.activeProfileId = owner.id;
  normalized.schemaVersion = defaultState.schemaVersion;
  const dekKey = await generateDEK();
  const encryptedData = await encryptJSONWithKey(normalized, dekKey);
  const ownerWrap = await wrapDEKForUser(dekKey, ownerPassphrase);
  const envelope = {
    schemaVersion: 10,
    format: "HOMIE_ENCRYPTED_V1",
    houseId: randomId("house"),
    meta: {
      createdAt: nowISO(),
      updatedAt: nowISO(),
      updatedByUserId: owner.id,
      homeName: normalized.household?.name || "Homie"
    },
    users: normalized.users.map((user) => ({
      userId: user.id,
      displayName: user.name,
      role: normalizeRoleSlug(user.role)
    })),
    keyrings: [
      {
        userId: owner.id,
        ...ownerWrap
      }
    ],
    data: {
      alg: "AES-GCM",
      ivB64: encryptedData.ivB64,
      ciphertextB64: encryptedData.ciphertextB64
    }
  };
  return { envelope, stateData: normalized, dekKey, owner };
}

async function createHouseFromForm() {
  if (!ensureCryptoSupport()) return;
  const homeNameInput = qs("#new-house-name");
  const ownerNameInput = qs("#new-house-owner-name");
  const passInput = qs("#new-house-owner-pass");
  const confirmInput = qs("#new-house-owner-pass-confirm");
  const homeName = homeNameInput?.value.trim() || "";
  const displayName = ownerNameInput?.value.trim() || "";
  const passphrase = passInput?.value || "";
  const confirmPass = confirmInput?.value || "";

  if (!homeName) {
    showToast("Error: el nombre del Homie es obligatorio.", "error");
    return;
  }
  if (!displayName) {
    showToast("Error: el nombre del owner es obligatorio.", "error");
    return;
  }
  if (!passphrase || passphrase.length < 8) {
    showToast("Error: la clave debe tener al menos 8 caracteres.", "error");
    return;
  }
  if (passphrase !== confirmPass) {
    showToast("Error: la confirmacion de clave no coincide.", "error");
    return;
  }
  if (securityState.envelope && !confirm("Se reemplazara la base actual. Continuar?")) {
    return;
  }

  const ownerId = generateId("u");
  const baseState = normalizeState({
    ...deepClone(defaultState),
    schemaVersion: 10,
    users: [
      {
        id: ownerId,
        name: displayName,
        role: "Owner",
        permissions: getRolePermissions("Owner"),
        financialResponsibilities: [],
        operationalResponsibilities: [],
        responsibilityNotes: ""
      }
    ],
    household: {
      ...deepClone(defaultState.household),
      name: homeName
    },
    activeProfileId: ownerId
  });

  try {
    const created = await createEncryptedEnvelopeFromState(baseState, ownerId, passphrase);
    securityState.envelope = created.envelope;
    securityState.dekKey = created.dekKey;
    securityState.currentUser = {
      userId: created.owner.id,
      displayName: created.owner.name,
      role: created.owner.role
    };
    securityState.unlocked = true;
    securityState.legacyDraft = null;
    state = created.stateData;
    addAuditLog("CREATE_USER", "user", created.owner.id, `Owner creado: ${created.owner.name}`);
    activeProfileId = created.owner.id;
    persistActiveProfile();
    persistLastSelectedUser(created.owner.id);
    await syncEnvelopeDataFromState();
    persistEncryptedEnvelope();
    uiState.forceWelcomeModal = false;
    if (homeNameInput) homeNameInput.value = "";
    if (ownerNameInput) ownerNameInput.value = "";
    if (passInput) passInput.value = "";
    if (confirmInput) confirmInput.value = "";
    renderAll();
    showToast("Guardado ✅");
  } catch (error) {
    showToast(`Error: ${error.message || "no se pudo crear la base."}`, "error");
  }
}

function buildDemoHomieState() {
  const today = todayISO();
  const currentMonth = monthKeyFromDate(today);
  const ownerId = "demo-owner";
  const roommateId = "demo-roommate";
  const partnerId = "demo-partner";
  const guestId = "demo-guest";
  const childId = "demo-child";
  const cleanerId = "demo-cleaner";
  const users = [
    {
      id: ownerId,
      name: "Ana Owner",
      role: "Owner",
      financialResponsibilities: ["demo-rent", "demo-internet"],
      operationalResponsibilities: ["demo-template-clean"],
      responsibilityNotes: "Administra usuarios, exporta el Homie y revisa pagos críticos."
    },
    {
      id: roommateId,
      name: "Luis Roommate",
      role: "Roommate",
      financialResponsibilities: ["demo-electricity"],
      operationalResponsibilities: ["demo-template-trash"],
      responsibilityNotes: "Puede crear tareas, registrar gastos y completar pendientes."
    },
    {
      id: partnerId,
      name: "Sofía Partner",
      role: "Partner",
      financialResponsibilities: ["demo-groceries"],
      operationalResponsibilities: ["demo-template-plants"],
      responsibilityNotes: "Colabora con tareas, inventario y finanzas del hogar."
    },
    {
      id: guestId,
      name: "Marco Guest",
      role: "Guest",
      financialResponsibilities: [],
      operationalResponsibilities: [],
      responsibilityNotes: "Perfil de lectura limitada para invitados."
    },
    {
      id: childId,
      name: "Nico Child",
      role: "Child",
      financialResponsibilities: [],
      operationalResponsibilities: ["demo-template-pet"],
      responsibilityNotes: "Puede ver y completar tareas asignadas, sin acceso financiero."
    },
    {
      id: cleanerId,
      name: "Rosa Cleaner",
      role: "Cleaner",
      financialResponsibilities: [],
      operationalResponsibilities: ["demo-template-clean"],
      responsibilityNotes: "Enfocado en tareas operativas, sin notas privadas ni finanzas."
    }
  ].map((user) => ({
    ...user,
    permissions: getRolePermissions(user.role)
  }));

  return normalizeState({
    ...deepClone(defaultState),
    schemaVersion: defaultState.schemaVersion,
    household: {
      name: "Casa Demo Hom.ie",
      currency: "CRC"
    },
    users,
    services: [
      {
        id: "demo-rent",
        name: "Alquiler",
        category: "Servicios",
        estimatedAmount: 325000,
        dueDay: 30,
        recurrence: "monthly",
        payerId: ownerId,
        frecuenciaGasto: "recurrente",
        tipoMonto: "fixed",
        esCompartido: true,
        reglaDivision: "fixed",
        participants: [
          { roommateId: ownerId, enabled: true, montoFijo: 125000, amount: 125000 },
          { roommateId, enabled: true, montoFijo: 100000, amount: 100000 },
          { roommateId: partnerId, enabled: true, montoFijo: 100000, amount: 100000 }
        ],
        contributionPlan: { enabled: true, frequency: "biweekly" }
      },
      {
        id: "demo-internet",
        name: "Internet fibra",
        category: "Servicios",
        estimatedAmount: 36000,
        dueDay: 12,
        recurrence: "monthly",
        payerId: ownerId,
        frecuenciaGasto: "recurrente",
        tipoMonto: "fixed",
        esCompartido: true,
        reglaDivision: "percentage",
        participants: [
          { roommateId: ownerId, enabled: true, porcentaje: 40 },
          { roommateId, enabled: true, porcentaje: 30 },
          { roommateId: partnerId, enabled: true, porcentaje: 30 }
        ]
      },
      {
        id: "demo-electricity",
        name: "Electricidad",
        category: "Servicios",
        estimatedAmount: 42000,
        dueDay: 20,
        recurrence: "monthly",
        payerId: roommateId,
        frecuenciaGasto: "recurrente",
        tipoMonto: "variable",
        montosPorMes: [
          { month: currentMonth, amount: 44850 },
          { month: monthKeyFromDate(addMonths(today, -1)), amount: 39200 }
        ],
        esCompartido: true,
        reglaDivision: "equal",
        participants: [
          { roommateId: ownerId, enabled: true },
          { roommateId, enabled: true },
          { roommateId: partnerId, enabled: true }
        ]
      },
      {
        id: "demo-groceries",
        name: "Supermercado mensual",
        category: "Comida",
        estimatedAmount: 95000,
        dueDay: "",
        recurrence: "none",
        payerId: partnerId,
        frecuenciaGasto: "no-recurrente",
        expenseDate: addDays(today, -3),
        tipoMonto: "fixed",
        esCompartido: true,
        reglaDivision: "equal",
        participants: [
          { roommateId: ownerId, enabled: true },
          { roommateId, enabled: true },
          { roommateId: partnerId, enabled: true }
        ]
      }
    ],
    abonos: [
      {
        id: "demo-abono-rent-owner",
        targetType: "servicio",
        targetId: "demo-rent",
        roommateId: ownerId,
        monto: 62500,
        fecha: addDays(today, -1),
        nota: "Primer abono quincenal de alquiler"
      },
      {
        id: "demo-abono-rent-roommate",
        targetType: "servicio",
        targetId: "demo-rent",
        roommateId,
        monto: 50000,
        fecha: addDays(today, -1),
        nota: "Primer abono quincenal de alquiler"
      },
      {
        id: "demo-abono-internet",
        targetType: "servicio",
        targetId: "demo-internet",
        roommateId: ownerId,
        monto: 36000,
        fecha: addDays(today, -2),
        nota: "Pago completo de internet"
      },
      {
        id: "demo-abono-shared",
        targetType: "gastoCompartido",
        targetId: "demo-shared-cleaning",
        roommateId,
        monto: 12000,
        fecha: today,
        nota: "Aporte parcial"
      }
    ],
    projects: [
      {
        id: "demo-project-deep-clean",
        title: "Preparar casa para visita familiar",
        description: "Proyecto demo con subtareas asignadas a distintos perfiles.",
        status: "doing",
        priority: "high",
        assignees: [ownerId, roommateId, partnerId],
        assignedRoles: ["Cleaner"],
        startDate: today,
        dueDate: addDays(today, 5),
        categoryId: "tc-home",
        visibility: "homie",
        subtasks: ["demo-task-project-1", "demo-task-project-2"],
        autoComplete: true
      }
    ],
    responsibilities: [
      {
        id: "demo-resp-trash",
        title: "Sacar basura y reciclaje",
        description: "Responsabilidad recurrente asignada por perfil y visible en calendario.",
        frequency: "weekly",
        anchorDate: today,
        assignees: [roommateId],
        assignedRoles: [],
        categoryId: "tc-home",
        visibility: "homie",
        active: true
      },
      {
        id: "demo-resp-pet-water",
        title: "Revisar agua de Moka",
        description: "Ejemplo de responsabilidad para rol Child/Teen.",
        frequency: "daily",
        anchorDate: today,
        assignees: [],
        assignedRoles: ["Child"],
        categoryId: "tc-home",
        visibility: "homie",
        active: true
      }
    ],
    taskTemplates: [
      {
        id: "demo-template-clean",
        title: "Limpiar cocina",
        description: "Rutina semanal para mantener áreas comunes listas.",
        frequency: "weekly",
        assignedToRoommateId: cleanerId,
        active: true,
        anchorDate: today
      },
      {
        id: "demo-template-trash",
        title: "Sacar basura",
        description: "Revisar reciclaje y bolsa principal.",
        frequency: "weekly",
        assignedToRoommateId: roommateId,
        active: true,
        anchorDate: addDays(today, 1)
      },
      {
        id: "demo-template-plants",
        title: "Revisar balcón",
        description: "Verificar plantas y ordenar macetas.",
        frequency: "monthly",
        assignedToRoommateId: partnerId,
        active: true,
        anchorDate: today
      },
      {
        id: "demo-template-pet",
        title: "Servir agua a Moka",
        description: "Responsabilidad sencilla para perfil Child.",
        frequency: "daily",
        assignedToRoommateId: childId,
        active: true,
        anchorDate: today
      }
    ],
    tasks: [
      {
        id: "demo-task-welcome",
        title: "Explorar el dashboard",
        notes: "Revisa Inicio, Calendario y el panel de notificaciones.",
        allDay: true,
        start: normalizeDayStartIso(today),
        end: normalizeDayEndIso(today),
        status: "todo",
        priority: "med",
        assignees: [ownerId],
        visibility: "homie",
        category: "operational",
        categoryId: "tc-home",
        source: { kind: "manual", id: "" }
      },
      {
        id: "demo-task-private",
        title: "Tarea privada de Owner",
        notes: "Sirve para probar visibilidad y permisos por perfil.",
        allDay: true,
        start: normalizeDayStartIso(addDays(today, 1)),
        end: normalizeDayEndIso(addDays(today, 1)),
        status: "doing",
        priority: "high",
        assignees: [ownerId],
        visibility: "private",
        category: "operational",
        categoryId: "tc-operational",
        source: { kind: "manual", id: "" }
      },
      {
        id: "demo-task-roommate",
        title: "Comprar bolsas reciclables",
        notes: "Ejemplo de tarea manual asignada a Roommate.",
        allDay: true,
        start: normalizeDayStartIso(addDays(today, 2)),
        end: normalizeDayEndIso(addDays(today, 2)),
        status: "todo",
        priority: "low",
        assignees: [roommateId],
        visibility: "homie",
        category: "operational",
        categoryId: "tc-home",
        source: { kind: "manual", id: "" }
      },
      {
        id: "demo-task-project-1",
        title: "Comprar snacks para visita",
        notes: "Subtarea vinculada a proyecto.",
        allDay: true,
        start: normalizeDayStartIso(addDays(today, 3)),
        end: normalizeDayEndIso(addDays(today, 3)),
        status: "done",
        priority: "med",
        assignees: [partnerId],
        projectId: "demo-project-deep-clean",
        visibility: "homie",
        category: "derived",
        categoryId: "tc-home",
        source: { domain: "project", refId: "demo-project-deep-clean", refType: "subtask", kind: "project", id: "demo-project-deep-clean" }
      },
      {
        id: "demo-task-project-2",
        title: "Ordenar sala y baño social",
        notes: "Subtarea vinculada a proyecto.",
        allDay: true,
        start: normalizeDayStartIso(addDays(today, 4)),
        end: normalizeDayEndIso(addDays(today, 4)),
        status: "todo",
        priority: "high",
        assignees: [cleanerId, roommateId],
        projectId: "demo-project-deep-clean",
        visibility: "homie",
        category: "derived",
        categoryId: "tc-home",
        source: { domain: "project", refId: "demo-project-deep-clean", refType: "subtask", kind: "project", id: "demo-project-deep-clean" }
      }
    ],
    budgets: [
      { id: "demo-budget-food", month: currentMonth, category: "Comida", amount: 180000, scope: "household", ownerId: "" },
      { id: "demo-budget-transport", month: currentMonth, category: "Transporte", amount: 55000, scope: "personal", ownerId: roommateId },
      { id: "demo-budget-services", month: currentMonth, category: "Servicios", amount: 420000, scope: "household", ownerId: "" }
    ],
    expenses: [
      { id: "demo-exp-super", amount: 68500, category: "Comida", date: addDays(today, -3), note: "Supermercado semanal", scope: "household", ownerId: "" },
      { id: "demo-exp-uber", amount: 8400, category: "Transporte", date: addDays(today, -1), note: "Traslado personal", scope: "personal", ownerId: roommateId }
    ],
    entries: [
      { id: "demo-income-owner", amount: 850000, date: addDays(today, -5), source: "Salario Ana", scope: "personal", ownerId, showInCalendar: false },
      { id: "demo-income-house", amount: 45000, date: today, source: "Reembolso depósito", scope: "household", ownerId: "", showInCalendar: true }
    ],
    savingsGoals: [
      { id: "demo-save-emergency", name: "Fondo de emergencia", targetAmount: 500000, currentAmount: 185000 },
      { id: "demo-save-trip", name: "Viaje familiar", targetAmount: 350000, currentAmount: 95000 }
    ],
    sharedExpenses: [
      {
        id: "demo-shared-cleaning",
        name: "Limpieza mensual profunda",
        totalAmount: 48000,
        recurrence: "monthly",
        splitRule: "equal",
        customSplits: {},
        schedule: { type: "single", dueDay: 18 },
        assigneeRule: "per-roommate",
        ownerId
      },
      {
        id: "demo-shared-furniture",
        name: "Mueble de sala",
        totalAmount: 120000,
        recurrence: "monthly",
        splitRule: "custom",
        customSplits: { [ownerId]: 50, [roommateId]: 25, [partnerId]: 25 },
        schedule: { type: "two-part", part1Day: 10, part1Amount: 60000, part2Day: 25 },
        assigneeRule: "owner",
        ownerId
      }
    ],
    inventory: [
      { id: "demo-inv-rice", name: "Arroz", category: "Alimentos", quantity: 1.5, unit: "kg", minQuantity: 2, reserveQuantity: 5, lastPurchasePrice: 1250, preferredStore: "Super", notes: "Bajo inventario para generar alerta" },
      { id: "demo-inv-soap", name: "Jabón lavaplatos", category: "Limpieza", quantity: 2, unit: "unidades", minQuantity: 1, reserveQuantity: 3, lastPurchasePrice: 1900 },
      { id: "demo-inv-coffee", name: "Café", category: "Alimentos", quantity: 0.25, unit: "kg", minQuantity: 0.5, reserveQuantity: 1, lastPurchasePrice: 4200 }
    ],
    shoppingLists: [
      {
        id: "demo-shopping-main",
        name: "Lista principal",
        items: [
          { id: "demo-shop-paper", name: "Papel higiénico", quantity: 1, unit: "paquete", estimatedPrice: 5200, done: false },
          { id: "demo-shop-fruit", name: "Frutas", quantity: 3, unit: "kg", estimatedPrice: 7500, done: false },
          { id: "demo-shop-detergent", name: "Detergente", quantity: 1, unit: "bolsa", estimatedPrice: 6800, linkedInventoryId: "demo-inv-soap", done: true }
        ]
      }
    ],
    plants: [
      { id: "demo-plant-monstera", name: "Monstera", location: "Sala", waterEveryDays: 4, lastWatered: addDays(today, -5) },
      { id: "demo-plant-basil", name: "Albahaca", location: "Cocina", waterEveryDays: 2, lastWatered: addDays(today, -1) }
    ],
    pets: [
      { id: "demo-pet-moka", name: "Moka", type: "Perro", feedingInfo: "7:00 y 18:30", vet: "Dra. Pérez", notes: "Vacunas al día" }
    ],
    notes: [
      {
        id: "demo-note-roles",
        title: "Demo de roles y claves",
        content: `Cambia de perfil desde Ajustes > Homie. Todos los perfiles demo usan la clave: ${DEMO_PASSPHRASE}. Prueba Owner, Roommate, Guest, Child y Cleaner para ver permisos distintos.`,
        tags: "demo, roles, permisos",
        pinned: true,
        createdAt: nowISO(),
        updatedAt: nowISO()
      },
      {
        id: "demo-note-rules",
        title: "Reglas de la casa",
        content: "Usar el calendario para pagos, compras y tareas recurrentes. Registrar abonos cuando alguien paga su parte.",
        tags: "casa, coordinación",
        pinned: false,
        createdAt: nowISO(),
        updatedAt: nowISO()
      }
    ],
    activeProfileId: ownerId
  });
}

async function loadDemoHomie() {
  if (!ensureCryptoSupport()) return;
  if (securityState.envelope && !confirm("Se reemplazara la base actual por una demo local. Continuar?")) {
    return;
  }

  const demoState = buildDemoHomieState();
  const ownerId = "demo-owner";
  try {
    const created = await createEncryptedEnvelopeFromState(demoState, ownerId, DEMO_PASSPHRASE);
    created.envelope.keyrings = [];
    for (const user of created.stateData.users) {
      const wrapped = await wrapDEKForUser(created.dekKey, DEMO_PASSPHRASE);
      created.envelope.keyrings.push({ userId: user.id, ...wrapped });
    }
    securityState.envelope = created.envelope;
    securityState.dekKey = created.dekKey;
    securityState.currentUser = {
      userId: created.owner.id,
      displayName: created.owner.name,
      role: created.owner.role
    };
    securityState.unlocked = true;
    securityState.legacyDraft = null;
    state = created.stateData;
    activeProfileId = created.owner.id;
    persistActiveProfile();
    persistLastSelectedUser(created.owner.id);
    addAuditLog("IMPORT_DATA", "data", created.envelope.houseId, "Cuenta demo cargada.");
    await syncEnvelopeDataFromState();
    persistEncryptedEnvelope();
    uiState.forceWelcomeModal = false;
    renderAll();
    setActiveSection("section-dashboard", false);
    showToast(`Demo cargado. Clave de perfiles: ${DEMO_PASSPHRASE}`);
  } catch (error) {
    showToast(`Error: ${error.message || "no se pudo cargar la demo."}`, "error");
  }
}

function clearLegacyDraft() {
  securityState.legacyDraft = null;
  renderLegacySummary(null);
  const ownerInput = qs("#legacy-owner-name");
  const passInput = qs("#legacy-owner-pass");
  const confirmInput = qs("#legacy-owner-pass-confirm");
  if (ownerInput) ownerInput.value = "";
  if (passInput) passInput.value = "";
  if (confirmInput) confirmInput.value = "";
  refreshAccessUI();
}

async function convertLegacyDraft() {
  if (!ensureCryptoSupport()) return;
  if (!securityState.legacyDraft) {
    showToast("Error: no hay datos legacy para convertir.", "error");
    return;
  }
  const ownerName = qs("#legacy-owner-name")?.value.trim() || "";
  const passphrase = qs("#legacy-owner-pass")?.value || "";
  const confirmPass = qs("#legacy-owner-pass-confirm")?.value || "";
  if (!ownerName) {
    showToast("Error: define el nombre del owner.", "error");
    return;
  }
  if (!passphrase || passphrase.length < 8) {
    showToast("Error: la clave debe tener al menos 8 caracteres.", "error");
    return;
  }
  if (passphrase !== confirmPass) {
    showToast("Error: la confirmacion de clave no coincide.", "error");
    return;
  }

  const converted = normalizeState({ ...securityState.legacyDraft, schemaVersion: 10 });
  let owner = converted.users.find((user) => normalizeRoleSlug(user.role) === "owner");
  if (!owner) {
    owner = {
      id: generateId("u"),
      name: ownerName,
      role: "Owner",
      permissions: getRolePermissions("Owner"),
      financialResponsibilities: [],
      operationalResponsibilities: [],
      responsibilityNotes: ""
    };
    converted.users.unshift(owner);
  } else {
    owner.name = ownerName;
    owner.permissions = mergePermissions(owner.role || "Owner", owner.permissions);
  }
  converted.activeProfileId = owner.id;
  converted.schemaVersion = 10;

  try {
    const created = await createEncryptedEnvelopeFromState(converted, owner.id, passphrase);
    securityState.envelope = created.envelope;
    securityState.dekKey = created.dekKey;
    securityState.currentUser = {
      userId: owner.id,
      displayName: owner.name,
      role: owner.role
    };
    securityState.unlocked = true;
    state = created.stateData;
    addAuditLog("IMPORT_DATA", "data", "legacy", "Migracion desde JSON legacy a modo encriptado.");
    addAuditLog("CREATE_USER", "user", owner.id, `Owner inicial para conversion: ${owner.name}`);
    activeProfileId = owner.id;
    persistActiveProfile();
    persistLastSelectedUser(owner.id);
    await syncEnvelopeDataFromState();
    persistEncryptedEnvelope();
    uiState.forceWelcomeModal = false;
    clearLegacyDraft();
    renderAll();
    showToast("Importacion exitosa");
  } catch (error) {
    showToast(`Error: ${error.message || "no se pudo convertir."}`, "error");
  }
}

async function unlockSessionForUser(userId, passphrase, auditMessage) {
  const envelope = securityState.envelope;
  if (!envelope) {
    throw new Error("primero importa o crea una base.");
  }
  const keyring = envelope.keyrings.find((item) => item.userId === userId);
  const user = envelope.users.find((item) => item.userId === userId);
  if (!keyring || !user) {
    throw new Error("ese usuario no tiene acceso por clave.");
  }

  const dekKey = await unwrapDEKForUser(passphrase, keyring);
  const decrypted = await decryptJSONWithKey(envelope.data.ivB64, envelope.data.ciphertextB64, dekKey);
  const migrated = migrateState(decrypted);
  if (!migrated) {
    throw new Error("no se pudo cargar la base.");
  }
  let selectedProfile = migrated.users.find((item) => item.id === userId);
  if (!selectedProfile) {
    selectedProfile = {
      id: user.userId,
      name: user.displayName,
      role: normalizeRole(user.role),
      permissions: getRolePermissions(normalizeRole(user.role)),
      financialResponsibilities: [],
      operationalResponsibilities: [],
      responsibilityNotes: ""
    };
    migrated.users.push(selectedProfile);
  }
  migrated.activeProfileId = selectedProfile.id;
  migrated.schemaVersion = Math.max(14, migrated.schemaVersion || 0);
  state = normalizeState(migrated);
  activeProfileId = selectedProfile.id;
  persistActiveProfile();
  securityState.dekKey = dekKey;
  securityState.currentUser = {
    userId: user.userId,
    displayName: user.displayName,
    role: normalizeRole(user.role)
  };
  securityState.unlocked = true;
  persistLastSelectedUser(user.userId);
  uiState.forceWelcomeModal = false;
  addAuditLog("IMPORT_DATA", "data", envelope.houseId || "", auditMessage);
  await syncEnvelopeDataFromState();
  persistEncryptedEnvelope();
  renderAll();
}

async function unlockDatabase() {
  if (!ensureCryptoSupport()) return;
  const userId = qs("#unlock-user")?.value || "";
  const passphrase = qs("#unlock-pass")?.value || "";
  if (!userId || !passphrase) {
    showToast("Error: selecciona usuario e ingresa la clave.", "error");
    return;
  }

  try {
    await unlockSessionForUser(userId, passphrase, "Base encriptada desbloqueada.");
    const passInput = qs("#unlock-pass");
    if (passInput) passInput.value = "";
    showToast("Importacion exitosa");
  } catch (error) {
    showToast(`Error: ${error.message || "clave incorrecta o base invalida."}`, "error");
  }
}

async function lockDatabase() {
  if (!(await prepareLeaveV2())) return;
  securityState.unlocked = false;
  securityState.currentUser = null;
  securityState.dekKey = null;
  activeProfileId = "";
  state = normalizeState(deepClone(defaultState));
  renderAll();
  showToast("Datos reiniciados");
}

async function exitHomie() {
  if (!(await prepareLeaveV2())) return;
  securityState.envelope = null;
  securityState.unlocked = false;
  securityState.currentUser = null;
  securityState.dekKey = null;
  securityState.legacyDraft = null;
  uiState.forceWelcomeModal = true;
  activeProfileId = "";
  state = normalizeState(deepClone(defaultState));
  renderAll();
  showToast("Sesión cerrada");
}

async function rotateAccessKey() {
  if (!ensureCryptoSupport()) return;
  if (!canManageAccess()) {
    showToast("Error: no tienes permiso para cambiar claves.", "error");
    return;
  }
  const userId = qs("#manage-user-select")?.value || "";
  const passphrase = qs("#rotate-pass")?.value || "";
  if (!userId || !passphrase || passphrase.length < 8) {
    showToast("Error: selecciona usuario y define una clave valida.", "error");
    return;
  }
  if (!securityState.dekKey || !securityState.envelope) {
    showToast("Error: la sesion no tiene clave de datos activa.", "error");
    return;
  }
  const wrapped = await wrapDEKForUser(securityState.dekKey, passphrase);
  securityState.envelope.keyrings = securityState.envelope.keyrings.filter((item) => item.userId !== userId);
  securityState.envelope.keyrings.push({ userId, ...wrapped });
  addAuditLog("UPDATE_USER", "user", userId, "Clave de acceso actualizada.");
  await syncEnvelopeDataFromState();
  persistEncryptedEnvelope();
  qs("#rotate-pass").value = "";
  refreshAccessUI();
  showToast("Guardado ✅");
}

async function updateOwnAccessKey() {
  if (!ensureCryptoSupport()) return;
  if (!securityState.unlocked || !securityState.currentUser) {
    showToast("Error: primero debes iniciar sesión.", "error");
    return;
  }
  const passphrase = qs("#own-pass-change")?.value || "";
  if (!passphrase || passphrase.length < 8) {
    showToast("Error: define una clave válida de al menos 8 caracteres.", "error");
    return;
  }
  if (!securityState.dekKey || !securityState.envelope) {
    showToast("Error: la sesión no tiene clave de datos activa.", "error");
    return;
  }
  const userId = securityState.currentUser.userId;
  const wrapped = await wrapDEKForUser(securityState.dekKey, passphrase);
  securityState.envelope.keyrings = securityState.envelope.keyrings.filter((item) => item.userId !== userId);
  securityState.envelope.keyrings.push({ userId, ...wrapped });
  addAuditLog("UPDATE_USER", "user", userId, "Clave propia actualizada.");
  await syncEnvelopeDataFromState();
  persistEncryptedEnvelope();
  const ownPassInput = qs("#own-pass-change");
  if (ownPassInput) ownPassInput.value = "";
  refreshAccessUI();
  showToast("Guardado ✅");
}

async function revokeAccessUser() {
  if (!canManageAccess()) {
    showToast("Error: no tienes permiso para revocar perfiles.", "error");
    return;
  }
  const userId = qs("#manage-user-select")?.value || "";
  if (!userId) {
    showToast("Error: selecciona un usuario.", "error");
    return;
  }
  if (securityState.currentUser && securityState.currentUser.userId === userId) {
    showToast("Error: no puedes revocar tu propio acceso activo.", "error");
    return;
  }
  const target = state.users.find((user) => user.id === userId);
  if (!target) {
    showToast("Error: usuario no encontrado.", "error");
    return;
  }
  if (!confirm(`Revocar acceso de ${target.name}?`)) return;

  state.users = state.users.filter((user) => user.id !== userId);
  securityState.envelope.keyrings = securityState.envelope.keyrings.filter((item) => item.userId !== userId);
  addAuditLog("DELETE_USER", "user", userId, `Usuario revocado: ${target.name}.`);
  await syncEnvelopeDataFromState();
  persistEncryptedEnvelope();
  renderAll();
  showToast("Guardado ✅");
}

function downloadStateAsJson() {
  if (!securityState.envelope) {
    showToast("Error: no hay base encriptada para exportar.", "error");
    return;
  }
  const payload = {
    ...securityState.envelope,
    schemaVersion: 10,
    format: "HOMIE_ENCRYPTED_V1"
  };
  const json = JSON.stringify(payload, null, 2);
  const blob = new Blob([json], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = "homie-encrypted.json";
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
  showToast("Guardado ✅");
}

function loadFromCloud() {
  alert("Stub: aqui se conectara un archivo de Google Drive en el futuro.");
}

function saveToCloud() {
  alert("Stub: aqui se guardara el archivo en la nube en el futuro.");
}

const agendaSync = {
  connect() {
    alert("Stub: aqui se conectara Google Calendar en el futuro.");
  },
  pull() {
    alert("Stub: aqui se importaran eventos desde Google Calendar.");
  },
  push() {
    alert("Stub: aqui se enviaran tareas a Google Calendar.");
  }
};

function setupImportExport() {
  const fileInput = qs("#secure-file-input");
  const openFileBtn = qs("#open-file-btn");
  const loadOtherBtn = qs("#load-other-homie-btn");
  const createNewHomieBtn = qs("#create-new-homie-btn");
  const logoutHomieBtn = qs("#logout-homie-btn");
  const welcomeStartBtn = qs("#welcome-start-btn");
  const welcomeFirstBtn = qs("#welcome-first-time-btn");
  const welcomeHaveFileBtn = qs("#welcome-have-file-btn");
  const welcomeDemoBtn = qs("#welcome-demo-btn");
  const modalBackBtn = qs("#modal-back-btn");
  const unlockBtn = qs("#unlock-btn");
  const lockBtn = qs("#lock-btn");
  const exportBtn = qs("#export-encrypted-btn");
  const createHouseBtn = qs("#create-house-btn");
  const cancelNewHouseBtn = qs("#cancel-new-house-btn");
  const convertLegacyBtn = qs("#convert-legacy-btn");
  const cancelLegacyBtn = qs("#cancel-legacy-btn");
  const rotateKeyBtn = qs("#rotate-key-btn");
  const updateOwnPassBtn = qs("#update-own-pass-btn");
  const revokeUserBtn = qs("#revoke-user-btn");
  const unlockUserSelect = qs("#unlock-user");
  const houseNameInput = qs("#new-house-name");
  const ownerNameInput = qs("#new-house-owner-name");
  const ownerPassInput = qs("#new-house-owner-pass");
  const ownerPassConfirmInput = qs("#new-house-owner-pass-confirm");

  const syncCreateButtonState = () => {
    const button = qs("#create-house-btn");
    if (!button) return;
    const homeName = houseNameInput?.value.trim() || "";
    const ownerName = ownerNameInput?.value.trim() || "";
    const pass = ownerPassInput?.value || "";
    const confirmPass = ownerPassConfirmInput?.value || "";
    button.disabled = !(homeName && ownerName && pass.length >= 8 && pass === confirmPass);
  };

  if (fileInput) {
    fileInput.addEventListener("change", (event) => {
      const file = event.target.files[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = async () => {
        try {
          const parsed = JSON.parse(reader.result);
          if (isEncryptedEnvelope(parsed)) {
            uiState.forceWelcomeModal = false;
            securityState.envelope = normalizeEnvelope(parsed);
            securityState.unlocked = false;
            securityState.currentUser = null;
            securityState.dekKey = null;
            securityState.legacyDraft = null;
            state = normalizeState(deepClone(defaultState));
            activeProfileId = "";
            renderAll();
            showToast("Importacion exitosa");
            return;
          }
          const legacy = parseLegacyPayload(parsed);
          if (!legacy) {
            showToast("Error: formato no reconocido.", "error");
            return;
          }
          securityState.legacyDraft = legacy.data;
          uiState.forceWelcomeModal = false;
          renderLegacySummary(legacy.data);
          refreshAccessUI();
          showToast("Importacion exitosa");
        } catch (error) {
          showToast("Error: no se pudo leer el JSON.", "error");
        }
      };
      reader.readAsText(file);
      fileInput.value = "";
    });
  }

  if (openFileBtn) {
    openFileBtn.addEventListener("click", () => {
      if (fileInput) fileInput.click();
    });
  }
  if (loadOtherBtn) {
    loadOtherBtn.addEventListener("click", () => {
      uiState.forceWelcomeModal = true;
      openAccessModal("load");
      if (fileInput) fileInput.click();
    });
  }
  if (createNewHomieBtn) {
    createNewHomieBtn.addEventListener("click", () => {
      uiState.forceWelcomeModal = true;
      openAccessModal("create");
    });
  }
  if (logoutHomieBtn) {
    logoutHomieBtn.addEventListener("click", () => exitHomie());
  }
  if (welcomeStartBtn) {
    welcomeStartBtn.addEventListener("click", () => {
      uiState.welcomeIntroSeen = true;
      openAccessModal("choice");
    });
  }
  if (welcomeFirstBtn) {
    welcomeFirstBtn.addEventListener("click", () => openAccessModal("create"));
  }
  if (welcomeHaveFileBtn) {
    welcomeHaveFileBtn.addEventListener("click", () => {
      uiState.forceWelcomeModal = false;
      openAccessModal("load");
    });
  }
  if (welcomeDemoBtn) {
    welcomeDemoBtn.addEventListener("click", () => loadDemoHomie());
  }
  if (modalBackBtn) {
    modalBackBtn.addEventListener("click", () => openAccessModal("choice"));
  }
  if (unlockBtn) unlockBtn.addEventListener("click", () => unlockDatabase());
  if (lockBtn) lockBtn.addEventListener("click", () => lockDatabase());
  if (exportBtn) {
    exportBtn.addEventListener("click", async () => {
      if (!guardPermission("data.importExport", "No tienes permiso para exportar datos.")) return;
      addAuditLog("EXPORT_DATA", "data", securityState.envelope?.houseId || "", "Exportacion de base encriptada.");
      await syncEnvelopeDataFromState();
      persistEncryptedEnvelope();
      downloadStateAsJson();
    });
  }

  [houseNameInput, ownerNameInput, ownerPassInput, ownerPassConfirmInput].forEach((input) => {
    if (!input) return;
    input.addEventListener("input", syncCreateButtonState);
  });
  if (createHouseBtn) {
    createHouseBtn.addEventListener("click", () => createHouseFromForm());
  }
  if (cancelNewHouseBtn) {
    cancelNewHouseBtn.addEventListener("click", () => openAccessModal("choice"));
  }
  if (convertLegacyBtn) convertLegacyBtn.addEventListener("click", () => convertLegacyDraft());
  if (cancelLegacyBtn) cancelLegacyBtn.addEventListener("click", () => clearLegacyDraft());
  if (rotateKeyBtn) rotateKeyBtn.addEventListener("click", () => rotateAccessKey());
  if (updateOwnPassBtn) updateOwnPassBtn.addEventListener("click", () => updateOwnAccessKey());
  if (revokeUserBtn) revokeUserBtn.addEventListener("click", () => revokeAccessUser());
  if (unlockUserSelect) {
    unlockUserSelect.addEventListener("change", () => {
      persistLastSelectedUser(unlockUserSelect.value || "");
    });
  }
  syncCreateButtonState();
  refreshAccessUI();
}

function openSwitchProfileModal() {
  const modal = qs("#switch-profile-modal");
  const passInput = qs("#switch-profile-pass");
  if (!modal) return;
  if (!securityState.envelope) {
    showToast("Error: primero debes cargar un Homie.", "error");
    return;
  }
  const options = getUnlockableUsers().map((user) => ({
    value: user.userId,
    label: `${user.displayName} (${normalizeRole(user.role)})`
  }));
  updateSelect("#switch-profile-user", options, "Selecciona perfil");
  const select = qs("#switch-profile-user");
  const wanted = securityState.lastSelectedUserId || securityState.currentUser?.userId || options[0]?.value || "";
  if (select && wanted && options.some((item) => item.value === wanted)) {
    select.value = wanted;
  }
  if (passInput) passInput.value = "";
  modal.classList.remove("hidden");
}

function closeSwitchProfileModal() {
  const modal = qs("#switch-profile-modal");
  if (modal) modal.classList.add("hidden");
}

function setupProfileSwitcher() {
  const openBtn = qs("#change-profile-btn");
  const cancelBtn = qs("#switch-profile-cancel-btn");
  const confirmBtn = qs("#switch-profile-confirm-btn");
  const select = qs("#switch-profile-user");
  if (openBtn) {
    openBtn.addEventListener("click", () => openSwitchProfileModal());
  }
  if (cancelBtn) {
    cancelBtn.addEventListener("click", () => closeSwitchProfileModal());
  }
  if (select) {
    select.addEventListener("change", () => persistLastSelectedUser(select.value || ""));
  }
  if (confirmBtn) {
    confirmBtn.addEventListener("click", async () => {
      if (!ensureCryptoSupport()) return;
      const userId = qs("#switch-profile-user")?.value || "";
      const passphrase = qs("#switch-profile-pass")?.value || "";
      if (!userId || !passphrase) {
        showToast("Error: selecciona perfil e ingresa la clave.", "error");
        return;
      }
      try {
        await unlockSessionForUser(userId, passphrase, `Cambio de perfil activo: ${getUserName(userId)}.`);
        closeSwitchProfileModal();
        showToast("Perfil activo actualizado ✅");
      } catch (error) {
        showToast(`Error: ${error.message || "clave incorrecta."}`, "error");
      }
    });
  }
}

function openTaskCreatePanel(prefillDate = "") {
  const panel = qs("#task-create-panel");
  const startDateInput = qs("#task-start-date");
  const endDateInput = qs("#task-end-date");
  const recStartInput = qs("#task-recurrence-start-date");
  const startTimeInput = qs("#task-start-time");
  const endTimeInput = qs("#task-end-time");
  if (panel) panel.classList.remove("hidden");
  const targetDate = prefillDate || agendaState.selectedDate || todayISO();
  if (startDateInput) startDateInput.value = targetDate;
  if (endDateInput) endDateInput.value = targetDate;
  if (recStartInput) recStartInput.value = targetDate;
  if (startTimeInput && !startTimeInput.value) startTimeInput.value = "09:00";
  if (endTimeInput && !endTimeInput.value) endTimeInput.value = "09:30";
  setActiveSection("section-tasks", true);
  activeTasksView = "operativas";
  qsa(".task-subtab-btn").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.taskTab === "operativas");
  });
  qsa(".tasks-view").forEach((view) => {
    view.classList.toggle("active", view.dataset.tasksView === "operativas");
  });
  qsa(".task-subtab-btn").forEach(btn=>btn.setAttribute("aria-selected",String(btn.dataset.taskTab === "operativas")));
  applyTaskHeadingV2();
  syncTaskModalFieldsV2();
  qs("#task-title")?.focus();
  panel?.scrollIntoView({block:"start",behavior:"smooth"});
}

function closeTaskCreatePanel() {
  const panel = qs("#task-create-panel");
  if (panel) panel.classList.add("hidden");
}

function openTaskDetailModal(taskId, occurrenceDate) {
  const modal = qs("#task-detail-modal");
  if (!modal) return;
  const originalTask = state.tasks.find((item) => item.id === taskId);
  if (!originalTask || !canViewTaskV2(originalTask)) return;
  detailContextV2 = {taskId, date:occurrenceDate || getTaskDueDate(originalTask)};
  const task = taskForOccurrenceV2(originalTask, detailContextV2.date);
  const startIso = getTaskStart(task);
  const endIso = getTaskEnd(task);
  qs("#task-detail-id").value = task.id;
  qs("#task-detail-title-input").value = task.title || "";
  qs("#task-detail-notes").value = task.notes || task.description || "";
  qs("#task-detail-start-date").value = isoToDate(startIso) || todayISO();
  qs("#task-detail-start-time").value = isoToTime(startIso) || "";
  qs("#task-detail-end-date").value = isoToDate(endIso) || isoToDate(startIso) || todayISO();
  qs("#task-detail-end-time").value = isoToTime(endIso) || "";
  qs("#task-detail-all-day").checked = Boolean(task.allDay || task.due?.allDay);
  qs("#task-detail-all-day").dispatchEvent(new Event("change"));
  qs("#task-detail-status").value = normalizeTaskStatus(task.status);
  qs("#task-detail-priority").value = task.priority || "";
  const assignees = getTaskAssignees(task);
  const assigneeSelect = qs("#task-detail-assignees");
  if (assigneeSelect) {
    Array.from(assigneeSelect.options).forEach((opt) => {
      opt.selected = assignees.includes(opt.value);
    });
  }
  qs("#task-detail-visibility-homie").checked = (task.visibility || "homie") === "homie";
  if (qs("#task-detail-category")) {
    qs("#task-detail-category").value = task.categoryId || "";
  }
  const detailCategory = (state.taskCategories || []).find((item) => item.id === task.categoryId);
  const detailCategoryLabel = detailCategory
    ? `${detailCategory.icon || "🏷️"} ${detailCategory.name}`
    : "Sin categoría";
  qs("#task-detail-meta").textContent = `Categoría: ${detailCategoryLabel} · Estado: ${taskStatusLabel(task.status)}`;
  const source = task.source || {};
  const sourceText = taskSourceLabelV2(task);
  qs("#task-detail-source").textContent = `Origen: ${sourceText}`;
  const recurrence = normalizeTaskEventRecurrence(task.recurrence, task);
  const recurrenceType = recurrence.enabled ? (recurrence.ruleType || "daily") : "none";
  if (qs("#task-detail-frequency")) {
    qs("#task-detail-frequency").value = recurrenceType;
  }
  if (qs("#task-detail-custom-interval")) {
    qs("#task-detail-custom-interval").value = recurrence.interval && recurrence.interval > 1 ? String(recurrence.interval) : "";
  }
  qsa("#task-detail-custom-days-row input[data-task-detail-custom-day]").forEach((input) => {
    input.checked = Array.isArray(recurrence.daysOfWeek) && recurrence.daysOfWeek.includes(Number(input.value));
  });
  if (qs("#task-detail-recurrence-start-date")) {
    qs("#task-detail-recurrence-start-date").value = recurrence.range?.startDate || isoToDate(startIso) || todayISO();
  }
  if (qs("#task-detail-recurrence-end-date")) {
    qs("#task-detail-recurrence-end-date").value = recurrence.range?.endDate || "";
  }
  syncTaskDetailFrequencyUI();
  const paymentPanel = qs("#task-detail-payment");
  const paidToggle = qs("#task-detail-paid-toggle");
  const paymentMeta = qs("#task-detail-payment-meta");
  if (task.payment && task.payment.isPaymentTask) {
    paymentPanel.classList.remove("hidden");
    paidToggle.checked = Boolean(task.payment.paid);
    const financeDetails = task.detailsByOrigin?.finance || {};
    const splitInfo = Array.isArray(financeDetails.split) && financeDetails.split.length > 0
      ? ` · Split: ${financeDetails.split.map((item) => `${getUserName(item.userId)} ${formatAmount(item.dueAmount)}`).join(", ")}`
      : "";
    paymentMeta.textContent = `Monto: ${formatAmount(task.payment.amount || 0)} · Moneda: ${task.payment.currency || state.household?.currency || "CRC"}${splitInfo}`;
  } else {
    paymentPanel.classList.add("hidden");
    paidToggle.checked = false;
    paymentMeta.textContent = "";
  }
  modal.classList.remove("hidden");
  prepareTaskModalV2(originalTask);
}

function closeTaskDetailModal() {
  const modal = qs("#task-detail-modal");
  if (modal) modal.classList.add("hidden");
}

function enforceOwnerOnboarding() {
  if (securityState.envelope) return;
  uiState.forceWelcomeModal = true;
  activeConfigView = "general";
  setActiveSection("section-data", false);
  openAccessModal("choice");
}

function requireOwnerSessionForUserCreation() {
  if (!securityState.envelope) return true;
  if (!securityState.unlocked || !canManageAccess()) {
    showToast("Error: no tienes permiso para crear perfiles.", "error");
    return false;
  }
  return true;
}

function hasOwnerExcept(userId = "") {
  return state.users.some((user) => normalizeRoleSlug(user.role) === "owner" && user.id !== userId);
}

function openAccessModal(mode = "choice") {
  const modal = qs("#welcome-modal");
  if (!modal) return;
  if (mode !== "intro") {
    uiState.welcomeIntroSeen = true;
  }
  modal.classList.remove("hidden");
  const intro = qs("#welcome-intro-panel");
  const choice = qs("#welcome-choice-panel");
  const create = qs("#modal-create-panel");
  const load = qs("#modal-load-panel");
  const title = qs("#welcome-modal-title");
  if (intro) intro.classList.toggle("hidden", mode !== "intro");
  if (choice) choice.classList.toggle("hidden", mode !== "choice");
  if (create) create.classList.toggle("hidden", mode !== "create");
  if (load) load.classList.toggle("hidden", mode !== "load");
  if (title) title.textContent = "Bienvenido a Hom.ie";
}

function hideAccessModal() {
  const modal = qs("#welcome-modal");
  if (!modal) return;
  modal.classList.add("hidden");
}

function setupLocalStorage() {
  securityState.lastSelectedUserId = localStorage.getItem(STORAGE_LAST_USER_KEY) || "";
  const raw = localStorage.getItem(STORAGE_ENCRYPTED_KEY);
  if (!raw) {
    uiState.forceWelcomeModal = true;
    refreshAccessUI();
    enforceOwnerOnboarding();
    return;
  }
  try {
    const parsed = JSON.parse(raw);
    const envelope = normalizeEnvelope(parsed);
    if (!envelope) {
      localStorage.removeItem(STORAGE_ENCRYPTED_KEY);
      uiState.forceWelcomeModal = true;
      refreshAccessUI();
      enforceOwnerOnboarding();
      return;
    }
    uiState.forceWelcomeModal = false;
    securityState.envelope = envelope;
    securityState.unlocked = false;
    securityState.currentUser = null;
    securityState.dekKey = null;
    state = normalizeState(deepClone(defaultState));
    activeProfileId = "";
  } catch (error) {
    showToast("Error: no se pudo restaurar la base encriptada.", "error");
    uiState.forceWelcomeModal = true;
  }
  refreshAccessUI();
  if (!securityState.envelope) {
    enforceOwnerOnboarding();
  }
}

function setupValidation() {
  const configs = [
    {
      form: "#service-form",
      rules: [
        { selector: "#service-name", validate: (value) => (!value.trim() ? "El nombre es obligatorio." : "") },
        { selector: "#service-category", validate: (value) => (value ? "" : "Selecciona una categoría.") },
        { selector: "#service-amount", validate: (value) => (Number(value) > 0 ? "" : "El monto debe ser mayor a 0.") },
        {
          selector: "#service-variable-amount",
          validate: (value) => (qs("#service-amount-type").value !== "variable" || Number(value) > 0 ? "" : "El monto variable debe ser mayor a 0.")
        },
        {
          selector: "#service-variable-month",
          validate: (value) => (qs("#service-amount-type").value !== "variable" || value ? "" : "Selecciona el mes del monto variable.")
        },
        {
          selector: "#service-expense-date",
          validate: (value) => (qs("#service-recurring-kind").value !== "no-recurrente" || value ? "" : "La fecha es obligatoria para gasto no recurrente.")
        },
        { selector: "#service-due-day", validate: (value) => (!value || (Number(value) >= 1 && Number(value) <= 31) ? "" : "El dia de pago debe estar entre 1 y 31.") }
      ]
    },
    {
      form: "#abono-form",
      rules: [
        { selector: "#abono-target", validate: (value) => (value ? "" : "Selecciona un objetivo.") },
        { selector: "#abono-roommate", validate: (value) => (value ? "" : "Selecciona un roommate.") },
        { selector: "#abono-amount", validate: (value) => (Number(value) > 0 ? "" : "El monto debe ser mayor a 0.") },
        { selector: "#abono-date", validate: (value) => (value ? "" : "La fecha es obligatoria.") }
      ]
    },
    {
      form: "#budget-form",
      rules: [
        { selector: "#budget-category", validate: (value) => (!value.trim() ? "La categoria es obligatoria." : "") },
        { selector: "#budget-amount", validate: (value) => (Number(value) > 0 ? "" : "El monto debe ser mayor a 0.") },
        { selector: "#budget-scope", validate: () => "" },
        {
          selector: "#budget-owner",
          validate: (value) => (qs("#budget-scope").value === "personal" && !value ? "Selecciona una persona." : "")
        }
      ]
    },
    {
      form: "#expense-form",
      rules: [
        { selector: "#expense-category", validate: (value) => (!value.trim() ? "La categoria es obligatoria." : "") },
        { selector: "#expense-amount", validate: (value) => (Number(value) > 0 ? "" : "El monto debe ser mayor a 0.") },
        { selector: "#expense-date", validate: (value) => (value ? "" : "La fecha es obligatoria.") },
        { selector: "#expense-scope", validate: () => "" },
        {
          selector: "#expense-owner",
          validate: (value) => (qs("#expense-scope").value === "personal" && !value ? "Selecciona una persona." : "")
        }
      ]
    },
    {
      form: "#income-form",
      rules: [
        { selector: "#income-source", validate: (value) => (!value.trim() ? "La fuente es obligatoria." : "") },
        { selector: "#income-amount", validate: (value) => (Number(value) > 0 ? "" : "El monto debe ser mayor a 0.") },
        { selector: "#income-date", validate: (value) => (value ? "" : "La fecha es obligatoria.") },
        { selector: "#income-scope", validate: () => "" },
        {
          selector: "#income-owner",
          validate: (value) => (qs("#income-scope").value === "personal" && !value ? "Selecciona una persona." : "")
        }
      ]
    },
    {
      form: "#savings-form",
      rules: [
        { selector: "#savings-name", validate: (value) => (!value.trim() ? "El nombre es obligatorio." : "") },
        { selector: "#savings-target", validate: (value) => (Number(value) > 0 ? "" : "El monto objetivo debe ser mayor a 0.") }
      ]
    },
    {
      form: "#savings-contribute-form",
      rules: [
        { selector: "#savings-select", validate: (value) => (value ? "" : "Selecciona una meta.") },
        { selector: "#savings-amount", validate: (value) => (Number(value) > 0 ? "" : "El aporte debe ser mayor a 0.") }
      ]
    },
    {
      form: "#shared-expense-form",
      rules: [
        { selector: "#shared-expense-name", validate: (value) => (!value.trim() ? "El nombre es obligatorio." : "") },
        { selector: "#shared-expense-total", validate: (value) => (Number(value) > 0 ? "" : "El monto total debe ser mayor a 0.") },
        {
          selector: "#shared-expense-due-day",
          validate: (value) => {
            if (qs("#shared-expense-schedule").value !== "single") return "";
            return Number(value) >= 1 && Number(value) <= 31 ? "" : "El dia de pago debe estar entre 1 y 31.";
          }
        },
        {
          selector: "#shared-expense-part1-day",
          validate: (value) => {
            if (qs("#shared-expense-schedule").value !== "two-part") return "";
            return Number(value) >= 1 && Number(value) <= 31 ? "" : "El dia parte 1 debe estar entre 1 y 31.";
          }
        },
        {
          selector: "#shared-expense-part2-day",
          validate: (value) => {
            if (qs("#shared-expense-schedule").value !== "two-part") return "";
            return Number(value) >= 1 && Number(value) <= 31 ? "" : "El dia parte 2 debe estar entre 1 y 31.";
          }
        },
        {
          selector: "#shared-expense-part1-amount",
          validate: (value) => {
            if (qs("#shared-expense-schedule").value !== "two-part") return "";
            return Number(value) > 0 ? "" : "El monto parte 1 debe ser mayor a 0.";
          }
        }
      ]
    },
    {
      form: "#plant-form",
      rules: [
        { selector: "#plant-name", validate: (value) => (!value.trim() ? "El nombre es obligatorio." : "") },
        { selector: "#plant-water", validate: (value) => (!value || Number(value) > 0 ? "" : "Riego cada (dias) debe ser mayor a 0.") }
      ]
    },
    {
      form: "#calendar-form",
      rules: [
        { selector: "#calendar-date", validate: (value) => (value ? "" : "La fecha es obligatoria.") },
        {
          selector: "#calendar-service",
          validate: (value) => (qs("#calendar-type").value === "service" && !value ? "Selecciona un servicio." : "")
        },
        {
          selector: "#calendar-task",
          validate: (value) => (qs("#calendar-type").value === "task" && !value ? "Selecciona un quehacer." : "")
        }
      ]
    },
    {
      form: "#task-form",
      rules: [
        { selector: "#task-title", validate: (value) => (!value.trim() ? "El titulo es obligatorio." : "") },
        { selector: "#task-start-date", validate: (value) => (value ? "" : "La fecha de inicio es obligatoria.") },
        { selector: "#task-end-date", validate: (value) => (value ? "" : "La fecha de fin es obligatoria.") },
        { selector: "#task-frequency", validate: (value) => (value ? "" : "Selecciona una frecuencia.") },
        {
          selector: "#task-custom-interval",
          validate: (value) => {
            if (qs("#task-frequency").value !== "custom") return "";
            const hasDays = qsa("#task-custom-days-row input[data-custom-day]:checked").length > 0;
            if (hasDays) return "";
            return Number(value) > 0 ? "" : "Selecciona dias o define cada N dias.";
          }
        }
      ]
    }
  ];

  configs.forEach((config) => registerFormValidation(config));
}

function ensureDefaultDates() {
  const selectors = [
    "#abono-date",
    "#expense-date",
    "#income-date",
    "#finance-anchor-date",
    "#service-expense-date",
    "#task-start-date",
    "#task-end-date",
    "#task-recurrence-start-date",
    "#project-start",
    "#resp-anchor-date"
  ];
  selectors.forEach((selector) => {
    const input = qs(selector);
    if (input && !input.value) {
      input.value = todayISO();
      input.dispatchEvent(new Event("input", { bubbles: true }));
    }
  });
  const monthInput = qs("#service-variable-month");
  if (monthInput && !monthInput.value) {
    monthInput.value = monthKeyFromDate(todayISO());
  }
  const categoryInput = qs("#service-category");
  if (categoryInput && !categoryInput.value && Array.isArray(state.categories) && state.categories.length > 0) {
    categoryInput.value = state.categories[0];
  }
  const startTime = qs("#task-start-time");
  const endTime = qs("#task-end-time");
  if (startTime && !startTime.value) startTime.value = "09:00";
  if (endTime && !endTime.value) endTime.value = "09:30";
}

function registerFormValidation(config) {
  const form = qs(config.form);
  if (!form) return;
  const inputs = config.rules
    .map((rule) => ({ ...rule, element: qs(rule.selector) }))
    .filter((rule) => rule.element);

  const run = () => {
    const hasErrors = inputs.some((rule) => {
      if (!isVisible(rule.element)) {
        setFieldError(rule.element, "");
        return false;
      }
      const message = rule.validate(rule.element.value);
      setFieldError(rule.element, message);
      return Boolean(message);
    });
    const submit = form.querySelector("button[type='submit']");
    if (submit) {
      submit.disabled = hasErrors;
    }
  };

  inputs.forEach((rule) => {
    rule.element.addEventListener("input", run);
    rule.element.addEventListener("change", run);
  });
  form.addEventListener("reset", () => window.setTimeout(run, 0));
  run();
}

function setFieldError(field, message) {
  if (!field || !field.id) return;
  const errorId = `${field.id}-error`;
  let errorEl = qs(`#${errorId}`);
  if (!errorEl) {
    errorEl = document.createElement("p");
    errorEl.id = errorId;
    errorEl.className = "field-error";
    field.closest(".form-row")?.appendChild(errorEl);
  }
  errorEl.textContent = message || "";
  field.setAttribute("aria-invalid", message ? "true" : "false");
  if (message) {
    field.setAttribute("aria-describedby", errorId);
  } else {
    field.removeAttribute("aria-describedby");
  }
}

function isVisible(element) {
  return Boolean(element.offsetParent || element.getClientRects().length);
}

function setupForms() {
  qs("#roommate-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    try {
    if (!guardPermission("general.manageRoommates", "No tienes permiso para administrar roommates.")) {
      return;
    }
    const id = qs("#roommate-id").value.trim();
    const name = qs("#roommate-name").value.trim();
    const roleSelect = qs("#roommate-role").value;
    const roleCustom = qs("#roommate-role-custom").value.trim();
    const role = roleSelect === "Custom" ? (roleCustom || "Custom") : roleSelect;
    const selectedPermissions = readPermissionChecklistValues();
    const autoPass = Boolean(qs("#roommate-pass-auto")?.checked);
    const passInput = qs("#roommate-pass");
    const passConfirmInput = qs("#roommate-pass-confirm");
    const generatedBox = qs("#roommate-generated-pass");
    const permissions = roleSelect === "Custom" && selectedPermissions.length > 0
      ? buildPermissionsFromChecklist(role, selectedPermissions)
      : getRolePermissions(role);

    if (!name) return;
    if (normalizeRoleSlug(role) === "owner" && hasOwnerExcept(id)) {
      showToast("Error: solo puede existir 1 owner por Homie.", "error");
      return;
    }

    if (id) {
      const roommate = state.users.find((u) => u.id === id);
      if (roommate) {
        roommate.name = name;
        roommate.role = role;
        roommate.permissions = mergePermissions(role, permissions);
        addAuditLog("UPDATE_USER", "user", roommate.id, `Usuario actualizado: ${roommate.name} (${roommate.role}).`);
      }
      if (generatedBox) {
        generatedBox.textContent = "";
        generatedBox.classList.add("hidden");
      }
    } else {
      if (!requireOwnerSessionForUserCreation()) return;
      const newId = generateId("u");
      let keyPassphrase = "";
      if (securityState.envelope) {
        if (!canManageAccess()) {
          showToast("Error: no tienes permiso para crear perfiles.", "error");
          return;
        }
        const rawPass = passInput?.value || "";
        const confirmPass = passConfirmInput?.value || "";
        keyPassphrase = autoPass
          ? `${Math.random().toString(36).slice(2, 7)}-${Math.random().toString(36).slice(2, 8)}-${Date.now().toString(36)}`
          : rawPass;
        if (!keyPassphrase || keyPassphrase.length < 8) {
          showToast("Error: la clave del perfil debe tener al menos 8 caracteres.", "error");
          return;
        }
        if (!autoPass && keyPassphrase !== confirmPass) {
          showToast("Error: la confirmacion de clave no coincide.", "error");
          return;
        }
      }
      state.users.push({ id: newId, name, role, permissions: mergePermissions(role, permissions) });
      activeRoommateId = newId;
      if (!activeProfileId) {
        activeProfileId = newId;
        persistActiveProfile();
      }
      if (securityState.envelope && securityState.dekKey) {
        const wrapped = await wrapDEKForUser(securityState.dekKey, keyPassphrase);
        securityState.envelope.keyrings = securityState.envelope.keyrings.filter((item) => item.userId !== newId);
        securityState.envelope.keyrings.push({ userId: newId, ...wrapped });
      }
      if (generatedBox) {
        if (autoPass && keyPassphrase) {
          generatedBox.textContent = `Clave generada para ${name}: ${keyPassphrase} (guardala ahora, no se vuelve a mostrar).`;
          generatedBox.classList.remove("hidden");
        } else {
          generatedBox.textContent = "";
          generatedBox.classList.add("hidden");
        }
      }
      addAuditLog("CREATE_USER", "user", newId, `Usuario creado desde Roommates: ${name} (${role}).`);
    }

    if (securityState.envelope && securityState.dekKey && securityState.unlocked) {
      await syncEnvelopeDataFromState();
      persistEncryptedEnvelope();
    }

    event.target.reset();
    qs("#roommate-id").value = "";
    if (passInput) passInput.value = "";
    if (passConfirmInput) passConfirmInput.value = "";
    syncRoleControlsUI();
    syncRoommatePasswordUI();
    renderAll();
    showToast("Guardado ✅");
    } catch (error) {
      showToast(`Error: ${error.message || "no se pudo guardar el perfil."}`, "error");
    }
  });

  qs("#responsibility-form").addEventListener("submit", (event) => {
    event.preventDefault();
    if (!guardPermission("general.manageRoommates", "No tienes permiso para administrar roommates.")) {
      return;
    }
    const roommate = getActiveRoommate();
    if (!roommate) {
      showToast("Error: primero crea un roommate.", "error");
      return;
    }

    const serviceIds = qsa("#responsibility-services input[type='checkbox']:checked").map((input) => input.value);
    const taskIds = qsa("#responsibility-tasks input[type='checkbox']:checked").map((input) => input.value);
    const notes = qs("#responsibility-notes").value.trim();

    roommate.financialResponsibilities = serviceIds;
    roommate.operationalResponsibilities = taskIds;
    roommate.responsibilityNotes = notes;

    renderRoommates();
    renderResponsibilities();
    renderRoommateTasks();
    renderCalendar();
    renderAgendaDay();
    showToast("Guardado ✅");
  });

  qs("#service-form").addEventListener("submit", (event) => {
    event.preventDefault();
    if (!guardPermission("finance.editSharedExpense", "No tienes permiso para editar gastos.")) {
      return;
    }
    const id = qs("#service-id").value.trim();
    const name = qs("#service-name").value.trim();
    const description = qs("#service-description")?.value.trim() || "";
    const amount = Number(qs("#service-amount").value) || 0;
    const category = qs("#service-category")?.value || "Servicios";
    const scope = qs("#service-scope")?.value || "household";
    const isService = normalizeNameKey(category) === normalizeNameKey("Servicios");
    const recurringKind = qs("#service-recurring-kind")?.value || "recurrente";
    const expenseDate = qs("#service-expense-date")?.value || "";
    const dueDayRaw = qs("#service-due-day").value.trim();
    const dueDay = dueDayRaw ? Number(dueDayRaw) : "";
    const payerId = qs("#service-payer").value;
    const recurrence = qs("#service-recurrence").value || "monthly";
    const rawAmountType = qs("#service-amount-type").value || "fixed";
    const amountType = recurringKind === "no-recurrente" ? "fixed" : rawAmountType;
    const variableMonth = qs("#service-variable-month").value || monthKeyFromDate(todayISO());
    const variableAmount = Number(qs("#service-variable-amount").value) || 0;
    const isShared = qs("#service-shared").checked;
    const divisionMode = qs("#service-division-mode").value || "payer-only";
    const contributionPlan = {
      enabled: Boolean(qs("#service-contribution-enabled")?.checked) && recurringKind === "recurrente",
      frequency: qs("#service-contribution-frequency")?.value || "biweekly"
    };
    const participants = collectServiceParticipants();
    const splitType = divisionMode;

    if (!name || !category || amount <= 0) return;
    if (recurringKind === "recurrente" && dueDay !== "" && (dueDay < 1 || dueDay > 31)) return;
    if (recurringKind === "no-recurrente" && !expenseDate) return;
    if (amountType === "variable" && variableAmount <= 0) return;
    if (isShared) {
      const enabledParticipants = participants.filter((item) => item.enabled !== false);
      if ((divisionMode === "fixed" || divisionMode === "percentage") && enabledParticipants.length === 0) return;
      if (divisionMode === "percentage") {
        const totalPercentage = enabledParticipants.reduce((sum, item) => sum + Number(item.porcentaje || 0), 0);
        if (Math.abs(totalPercentage - 100) > 0.05) return;
      }
    }

    if (id) {
      const service = state.services.find((s) => s.id === id);
      if (service) {
        service.name = name;
        service.description = description;
        service.estimatedAmount = amount;
        service.dueDay = dueDay;
        service.recurrence = recurrence;
        service.payerId = payerId;
        service.splitType = splitType;
        service.tipoMonto = amountType;
        service.isService = isService;
        service.category = category;
        service.scope = scope;
        service.frecuenciaGasto = recurringKind;
        service.expenseDate = recurringKind === "no-recurrente" ? expenseDate : "";
        service.esCompartido = isShared;
        service.reglaDivision = divisionMode;
        service.contributionPlan = contributionPlan;
        service.participants = participants;
        service.split = {
          type: divisionMode === "fixed" ? "fixedAmounts" : (divisionMode === "percentage" ? "percentage" : (isShared ? "equal" : "onlyResponsible")),
          participants: participants.map((item) => ({
            userId: item.roommateId,
            enabled: item.enabled !== false,
            percentage: Number(item.porcentaje || 0),
            amount: Number(item.montoFijo || 0)
          }))
        };
        service.amount = {
          mode: amountType === "variable" ? "variable" : "fixed",
          fixedValue: Number(amount || 0),
          variableHistory: Array.isArray(service.amount?.variableHistory) ? service.amount.variableHistory : [],
          estimation: service.amount?.estimation || {}
        };
        if (amountType === "variable") {
          setServiceAmountForMonth(service, variableMonth, variableAmount);
        }
        addAuditLog("UPDATE_EXPENSE", "service", service.id, `Gasto actualizado: ${service.name}.`);
      }
    } else {
      const createdService = normalizeService({
        id: generateId("s"),
        name,
        description,
        estimatedAmount: amount,
        dueDay,
        recurrence,
        payerId,
        splitType,
        isService,
        category,
        scope,
        frecuenciaGasto: recurringKind,
        expenseDate: recurringKind === "no-recurrente" ? expenseDate : "",
        tipoMonto: amountType,
        montosPorMes: amountType === "variable" && variableAmount > 0
          ? [{ month: variableMonth, amount: variableAmount }]
          : [],
        esCompartido: isShared,
        reglaDivision: divisionMode,
        contributionPlan,
        participants,
        split: {
          type: divisionMode === "fixed" ? "fixedAmounts" : (divisionMode === "percentage" ? "percentage" : (isShared ? "equal" : "onlyResponsible")),
          participants: participants.map((item) => ({
            userId: item.roommateId,
            enabled: item.enabled !== false,
            percentage: Number(item.porcentaje || 0),
            amount: Number(item.montoFijo || 0)
          }))
        },
        amount: {
          mode: amountType === "variable" ? "variable" : "fixed",
          fixedValue: Number(amount || 0),
          variableHistory: amountType === "variable" && variableAmount > 0
            ? [{ periodKey: variableMonth, billedAmount: variableAmount, paidAt: null }]
            : [],
          estimation: {}
        }
      });
      state.services.push(createdService);
      addAuditLog("CREATE_EXPENSE", "service", createdService.id, `Gasto creado: ${createdService.name}.`);
    }

    event.target.reset();
    qs("#service-id").value = "";
    if (qs("#service-variable-month")) {
      qs("#service-variable-month").value = monthKeyFromDate(todayISO());
    }
    syncServiceControlsUI();
    renderServiceParticipantsInputs({});
    ensureFinanceTasks();
    renderAll();
    showToast("Guardado ✅");
  });

  const abonoForm = qs("#abono-form");
  if (abonoForm) {
    abonoForm.addEventListener("submit", (event) => {
      event.preventDefault();
      if (!guardPermission("finance.addExpense", "No tienes permiso para registrar abonos.")) {
        return;
      }
      const targetRaw = qs("#abono-target").value;
      const { targetType, targetId } = parseAbonoTarget(targetRaw);
      const roommateId = qs("#abono-roommate").value;
      const monto = Number(qs("#abono-amount").value) || 0;
      const fecha = qs("#abono-date").value || todayISO();
      const nota = qs("#abono-note").value.trim();

      if (!targetType || !targetId || !roommateId || monto <= 0) return;

      const abono = {
        id: generateId("abono"),
        targetType,
        targetId,
        roommateId,
        monto,
        fecha,
        nota
      };
      getAbonos().push(abono);
      if (targetType === "meta") {
        const goal = state.savingsGoals.find((item) => item.id === targetId);
        if (goal) {
          goal.currentAmount = Number(goal.currentAmount || 0) + monto;
        }
      }
      linkAbonoToTask(abono);
      addAuditLog("ADD_ABONO", "abono", abono.id, `Abono registrado por ${formatAmount(monto)}.`);

      event.target.reset();
      renderAll();
      showToast("Guardado ✅");
    });
  }

  qs("#task-form").addEventListener("submit", (event) => {
    event.preventDefault();
    const id = qs("#task-id").value.trim();
    const permissionNeeded = id ? "tasks.edit" : "tasks.create";
    if (!guardPermission(permissionNeeded, "No tienes permiso para gestionar tareas.")) {
      return;
    }
    const title = qs("#task-title").value.trim();
    const notes = qs("#task-description").value.trim();
    const startDate = qs("#task-start-date")?.value || todayISO();
    const endDateInput = qs("#task-end-date")?.value || startDate;
    const allDay = Boolean(qs("#task-all-day")?.checked);
    const startTime = allDay ? "00:00" : (qs("#task-start-time")?.value || "09:00");
    const endTime = allDay ? "00:00" : (qs("#task-end-time")?.value || "09:30");
    const startIso = allDay ? normalizeDayStartIso(startDate) : toIsoDateTime(startDate, startTime);
    const endRaw = allDay ? normalizeDayStartIso(endDateInput) : toIsoDateTime(endDateInput, endTime);
    const endIso = allDay ? normalizeDayEndIso(startDate) : ensureEndAfterStart(startIso, endRaw);
    const status = qs("#task-status")?.value || "todo";
    const priority = qs("#task-priority")?.value || null;
    const recurrenceRule = parseRecurrence(qs("#task-frequency").value || "once");
    const customDays = qsa("#task-custom-days-row input[data-custom-day]:checked").map((input) => Number(input.value));
    const customInterval = Number(qs("#task-custom-interval").value) || 0;
    const recurrenceStartDate = qs("#task-recurrence-start-date")?.value || startDate;
    const recurrenceEndDate = qs("#task-recurrence-end-date")?.value || null;
    const assignedSelect = qs("#task-assigned");
    const assignees = assignedSelect
      ? Array.from(assignedSelect.selectedOptions || []).map((opt) => opt.value).filter(Boolean)
      : [];
    const assignedRoles = Array.from(qs("#task-assigned-roles")?.selectedOptions || []).map((option) => normalizeRole(option.value)).filter(Boolean);
    const assigneesFromRoles = getUserIdsForRoles(assignedRoles);
    const allAssignees = Array.from(new Set([...assignees, ...assigneesFromRoles]));
    const visibility = qs("#task-visibility-homie")?.checked ? "homie" : "private";
    const projectId = qs("#task-project")?.value || "";
    const categoryId = qs("#task-category")?.value || null;
    const categoryIcon = qs("#task-category-icon")?.value.trim() || null;
    const categoryName = qs("#task-category-new-name")?.value.trim() || "";

    if (!title) return;
    let finalCategoryId = categoryId;
    let finalCategoryIcon = categoryIcon;
    if (categoryName) {
      const createdCategory = ensureTaskCategory(categoryName, categoryIcon || suggestCategoryIcon(categoryName));
      finalCategoryId = createdCategory?.id || finalCategoryId;
      finalCategoryIcon = createdCategory?.icon || finalCategoryIcon;
    }

    const recurrence = {
      enabled: recurrenceRule !== "none",
      ruleType: recurrenceRule === "none" ? "daily" : recurrenceRule,
      interval: recurrenceRule === "biweekly"
        ? 2
        : (recurrenceRule === "custom" ? Math.max(1, customInterval || 1) : 1),
      daysOfWeek: (recurrenceRule === "custom" || recurrenceRule === "weekly" || recurrenceRule === "biweekly")
        ? customDays
        : [],
      range: {
        startDate: recurrenceStartDate || startDate,
        endDate: recurrenceEndDate || null
      }
    };

    const eventPayload = normalizeTask({
      ...(id ? (state.tasks.find((item) => item.id === id) || {}) : {}),
      id: id || undefined,
      title,
      notes,
      description: notes,
      allDay,
      start: startIso,
      end: endIso,
      status,
      priority,
      relatedUsers: allAssignees,
      assignees: allAssignees,
      assignedRoles,
      projectId,
      visibility,
      category: "operational",
      categoryId: finalCategoryId,
      categoryIcon: finalCategoryIcon || (finalCategoryId
        ? (state.taskCategories || []).find((item) => item.id === finalCategoryId)?.icon || null
        : null),
      origin: "operational",
      source: { domain: null, refId: null, refType: "manual", kind: "manual", id: "" },
      recurrence
    });
    const check = validateEvent(eventPayload);
    if (!check.valid) {
      showToast(`Error: ${check.errors[0]}`, "error");
      return;
    }

    if (id) {
      const task = state.tasks.find((item) => item.id === id);
      if (task) {
        Object.assign(task, eventPayload);
        addAuditLog("UPDATE_TASK", "task", task.id, `Tarea actualizada: ${task.title}.`);
      }
    } else {
      const createdTask = createTask(eventPayload);
      addAuditLog("CREATE_TASK", "task", createdTask.id, `Tarea creada: ${createdTask.title}.`);
    }

    event.target.reset();
    qs("#task-id").value = "";
    if (qs("#task-all-day")) qs("#task-all-day").checked = true;
    if (qs("#task-visibility-homie")) qs("#task-visibility-homie").checked = true;
    if (qs("#task-start-date")) qs("#task-start-date").value = todayISO();
    if (qs("#task-end-date")) qs("#task-end-date").value = todayISO();
    if (qs("#task-recurrence-start-date")) qs("#task-recurrence-start-date").value = todayISO();
    if (qs("#task-start-time")) qs("#task-start-time").value = "09:00";
    if (qs("#task-end-time")) qs("#task-end-time").value = "09:30";
    qsa("#task-custom-days-row input[data-custom-day]").forEach((input) => { input.checked = false; });
    qs("#task-custom-interval").value = "";
    if (qs("#task-recurrence-end-date")) qs("#task-recurrence-end-date").value = "";
    if (qs("#task-category-new-name")) qs("#task-category-new-name").value = "";
    if (qs("#task-category-icon")) qs("#task-category-icon").value = "";
    if (qs("#task-project")) qs("#task-project").value = "";
    syncTaskFrequencyUI();
    closeTaskCreatePanel();
    renderAll();
    qs("#task-open-create-btn")?.focus();
    showToast("Tarea creada. Podés verla en la lista y en tu agenda.");
  });

  const projectForm = qs("#project-form");
  if (projectForm) {
    projectForm.addEventListener("submit", (event) => {
      event.preventDefault();
      if (!guardPermission("tasks.create", "No tienes permiso para crear proyectos.")) {
        return;
      }
      const id = qs("#project-id").value.trim();
      const title = qs("#project-title").value.trim();
      const description = qs("#project-description").value.trim();
      const assignees = Array.from(qs("#project-assigned")?.selectedOptions || []).map((option) => option.value).filter(Boolean);
      const assignedRoles = Array.from(qs("#project-roles")?.selectedOptions || []).map((option) => normalizeRole(option.value)).filter(Boolean);
      const startDate = qs("#project-start").value || todayISO();
      const dueDate = qs("#project-due").value || "";
      const categoryId = qs("#project-category").value || "";
      const visibility = qs("#project-visibility-homie")?.checked ? "homie" : "private";
      const subtaskLines = (qs("#project-subtasks").value || "")
        .split("\n")
        .map((line) => line.trim())
        .filter(Boolean);
      if (!title) return;

      let project = id ? state.projects.find((item) => item.id === id) : null;
      if (!project) {
        project = normalizeProject({ id: id || generateId("project"), title });
        state.projects.push(project);
      }

      Object.assign(project, normalizeProject({
        ...project,
        title,
        description,
        status: qs("#project-status").value || "todo",
        priority: qs("#project-priority").value || null,
        assignees,
        assignedRoles,
        startDate,
        dueDate,
        categoryId,
        visibility,
        updatedAt: nowISO()
      }));

      const taskAssignees = Array.from(new Set([...assignees, ...getUserIdsForRoles(assignedRoles)]));
      subtaskLines.forEach((line) => {
        const task = createTask({
          title: line,
          notes: description,
          description,
          allDay: true,
          due: { date: dueDate || startDate, time: null, allDay: true },
          status: "todo",
          priority: project.priority,
          assignees: taskAssignees,
          projectId: project.id,
          category: "derived",
          categoryId,
          origin: "project",
          visibility,
          source: { domain: "project", refId: project.id, refType: "subtask", kind: "project", id: project.id }
        });
        project.subtasks = Array.from(new Set([...(project.subtasks || []), task.id]));
      });

      syncProjectProgress();
      event.target.reset();
      qs("#project-id").value = "";
      if (qs("#project-visibility-homie")) qs("#project-visibility-homie").checked = true;
      renderAll();
      showToast("Proyecto guardado ✅");
    });
  }

  const responsibilityTemplateForm = qs("#responsibility-template-form");
  if (responsibilityTemplateForm) {
    responsibilityTemplateForm.addEventListener("submit", (event) => {
      event.preventDefault();
      if (!guardPermission("tasks.create", "No tienes permiso para crear responsabilidades.")) {
        return;
      }
      const id = qs("#resp-id").value.trim();
      const title = qs("#resp-title").value.trim();
      if (!title) return;
      const payload = normalizeResponsibility({
        id: id || generateId("resp"),
        title,
        description: qs("#resp-description").value.trim(),
        frequency: qs("#resp-frequency").value || "weekly",
        customInterval: Number(qs("#resp-custom-interval")?.value || 0) || 0,
        anchorDate: qs("#resp-anchor-date").value || todayISO(),
        assignees: Array.from(qs("#resp-assigned")?.selectedOptions || []).map((option) => option.value).filter(Boolean),
        assignedRoles: Array.from(qs("#resp-roles")?.selectedOptions || []).map((option) => normalizeRole(option.value)).filter(Boolean),
        categoryId: qs("#resp-category").value || "",
        visibility: qs("#resp-visibility-homie")?.checked ? "homie" : "private",
        active: true,
        updatedAt: nowISO()
      });

      const existing = id ? state.responsibilities.find((item) => item.id === id) : null;
      if (existing) {
        Object.assign(existing, payload);
      } else {
        state.responsibilities.push(payload);
      }

      event.target.reset();
      qs("#resp-id").value = "";
      if (qs("#resp-anchor-date")) qs("#resp-anchor-date").value = todayISO();
      if (qs("#resp-visibility-homie")) qs("#resp-visibility-homie").checked = true;
      ensureResponsibilitiesTasksForUpcoming(14);
      renderAll();
      showToast("Responsabilidad guardada ✅");
    });
  }

  const openCreateTaskBtn = qs("#task-open-create-btn");
  if (openCreateTaskBtn) {
    openCreateTaskBtn.addEventListener("click", () => openTaskCreatePanel(todayISO()));
  }
  const cancelCreateTaskBtn = qs("#task-cancel-create-btn");
  if (cancelCreateTaskBtn) {
    cancelCreateTaskBtn.addEventListener("click", () => closeTaskCreatePanel());
  }
  const createTaskCategoryBtn = qs("#task-category-create-btn");
  if (createTaskCategoryBtn) {
    createTaskCategoryBtn.addEventListener("click", () => {
      const name = qs("#task-category-new-name")?.value.trim() || "";
      const icon = qs("#task-category-icon")?.value.trim() || "";
      if (!name) return;
      const category = ensureTaskCategory(name, icon || suggestCategoryIcon(name));
      updateSelectOptions();
      if (category && qs("#task-category")) {
        qs("#task-category").value = category.id;
      }
      showToast("Categoría creada ✅");
    });
  }
  syncTaskDateTimes("task");

  ["#task-filter-date", "#task-filter-assignee", "#task-filter-origin", "#task-filter-status", "#task-filter-category"].forEach((selector) => {
    const input = qs(selector);
    if (!input) return;
    input.addEventListener("change", () => renderTasks());
  });

  const inboxList = qs("#task-inbox-list");
  if (inboxList) {
    inboxList.addEventListener("click", (event) => {
      const actionBtn = event.target.closest("button[data-action]");
      if (!actionBtn) return;
      const { action, id } = actionBtn.dataset;
      if (action === "open-task-detail") {
        openTaskDetailModal(id, actionBtn.dataset.date);
        return;
      }
      const task = state.tasks.find((item) => item.id === id);
      if (!task) return;
      if (action === "done-task") {
        if (!guardPermission("tasks.complete", "No tienes permiso para completar tareas.")) return;
        if (!completeTaskFromUIV2(task, actionBtn.dataset.date)) return;
        addAuditLog("COMPLETE_TASK", "task", task.id, `Tarea completada: ${task.title}.`);
        renderAll();
      }
    });
  }

  const projectList = qs("#project-list");
  if (projectList) {
    projectList.addEventListener("click", (event) => {
      const actionBtn = event.target.closest("button[data-action]");
      if (!actionBtn) return;
      const { action, id } = actionBtn.dataset;
      const project = state.projects.find((item) => item.id === id);
      if (!project) return;
      if (!guardPermission("tasks.edit", "No tienes permiso para editar proyectos.")) return;

      if (action === "edit-project") {
        qs("#project-id").value = project.id;
        qs("#project-title").value = project.title;
        qs("#project-description").value = project.description || "";
        qs("#project-status").value = project.status || "todo";
        qs("#project-priority").value = project.priority || "";
        qs("#project-start").value = project.startDate || todayISO();
        qs("#project-due").value = project.dueDate || "";
        qs("#project-category").value = project.categoryId || "";
        if (qs("#project-visibility-homie")) qs("#project-visibility-homie").checked = project.visibility !== "private";
        setMultiSelectValues("#project-assigned", project.assignees || []);
        setMultiSelectValues("#project-roles", project.assignedRoles || []);
        qs("#project-subtasks").value = "";
        qs("#project-form")?.scrollIntoView({ behavior: "smooth", block: "start" });
      }

      if (action === "complete-project") {
        project.status = "done";
        getProjectTasks(project).forEach((task) => {
          if (isTaskOpen(task)) setTaskStatus(task, "done");
        });
        project.updatedAt = nowISO();
        renderAll();
      }

      if (action === "delete-project") {
        state.projects = state.projects.filter((item) => item.id !== id);
        state.tasks.forEach((task) => {
          if (task.projectId === id) task.projectId = "";
        });
        renderAll();
      }
    });
  }

  const responsibilityTemplateList = qs("#responsibility-template-list");
  if (responsibilityTemplateList) {
    responsibilityTemplateList.addEventListener("click", (event) => {
      const actionBtn = event.target.closest("button[data-action]");
      if (!actionBtn) return;
      const { action, id } = actionBtn.dataset;
      const responsibility = state.responsibilities.find((item) => item.id === id);
      if (!responsibility) return;
      if (!guardPermission("tasks.edit", "No tienes permiso para editar responsabilidades.")) return;

      if (action === "edit-responsibility-template") {
        qs("#resp-id").value = responsibility.id;
        qs("#resp-title").value = responsibility.title;
        qs("#resp-description").value = responsibility.description || "";
        qs("#resp-frequency").value = responsibility.frequency || "weekly";
        if (qs("#resp-custom-interval")) qs("#resp-custom-interval").value = responsibility.customInterval || "";
        qs("#resp-anchor-date").value = responsibility.anchorDate || todayISO();
        qs("#resp-category").value = responsibility.categoryId || "";
        if (qs("#resp-visibility-homie")) qs("#resp-visibility-homie").checked = responsibility.visibility !== "private";
        setMultiSelectValues("#resp-assigned", responsibility.assignees || []);
        setMultiSelectValues("#resp-roles", responsibility.assignedRoles || []);
        qs("#responsibility-template-form")?.scrollIntoView({ behavior: "smooth", block: "start" });
      }

      if (action === "generate-responsibility-template") {
        ensureResponsibilityTasksForDate(todayISO());
        renderAll();
      }

      if (action === "delete-responsibility-template") {
        state.responsibilities = state.responsibilities.filter((item) => item.id !== id);
        renderAll();
      }
    });
  }

  const taskDetailSaveBtn = qs("#task-detail-save-btn");
  if (taskDetailSaveBtn) {
    taskDetailSaveBtn.addEventListener("click", () => {
      const taskId = qs("#task-detail-id")?.value || "";
      const task = state.tasks.find((item) => item.id === taskId);
      if (!task) return;
      if (!guardPermission("tasks.edit", "No tienes permiso para editar tareas.")) {
        return;
      }
      const assigneeSelect = qs("#task-detail-assignees");
      const assignees = assigneeSelect
        ? Array.from(assigneeSelect.selectedOptions || []).map((opt) => opt.value).filter(Boolean)
        : [];
      const allDay = Boolean(qs("#task-detail-all-day")?.checked);
      const startDate = qs("#task-detail-start-date")?.value || getTaskDueDate(task) || todayISO();
      const endDate = qs("#task-detail-end-date")?.value || startDate;
      const startTime = allDay ? "00:00" : (qs("#task-detail-start-time")?.value || "09:00");
      const endTime = allDay ? "00:00" : (qs("#task-detail-end-time")?.value || "09:30");
      const startIso = allDay ? normalizeDayStartIso(startDate) : toIsoDateTime(startDate, startTime);
      const endRaw = allDay ? normalizeDayStartIso(endDate) : toIsoDateTime(endDate, endTime);
      const endIso = allDay ? normalizeDayEndIso(startDate) : ensureEndAfterStart(startIso, endRaw);
      const detailFrequency = parseRecurrence(qs("#task-detail-frequency")?.value || "none");
      const detailCustomDays = qsa("#task-detail-custom-days-row input[data-task-detail-custom-day]:checked").map((input) => Number(input.value));
      const detailCustomInterval = Number(qs("#task-detail-custom-interval")?.value || 0) || 0;
      const detailRecStart = qs("#task-detail-recurrence-start-date")?.value || startDate;
      const detailRecEnd = qs("#task-detail-recurrence-end-date")?.value || null;
      const recurrence = {
        enabled: detailFrequency !== "none",
        ruleType: detailFrequency === "none" ? "daily" : detailFrequency,
        interval: detailFrequency === "biweekly"
          ? 2
          : (detailFrequency === "custom" ? Math.max(1, detailCustomInterval || 1) : 1),
        daysOfWeek: (detailFrequency === "custom" || detailFrequency === "weekly" || detailFrequency === "biweekly")
          ? detailCustomDays
          : [],
        range: {
          startDate: detailRecStart,
          endDate: detailRecEnd || null
        }
      };
      const payload = normalizeTask({
        ...task,
        title: qs("#task-detail-title-input")?.value.trim() || task.title,
        notes: qs("#task-detail-notes")?.value.trim() || "",
        description: qs("#task-detail-notes")?.value.trim() || "",
        allDay,
        start: startIso,
        end: endIso,
        status: qs("#task-detail-status")?.value || task.status,
        priority: qs("#task-detail-priority")?.value || null,
        relatedUsers: assignees,
        assignees,
        categoryId: qs("#task-detail-category")?.value || null,
        recurrence,
        visibility: qs("#task-detail-visibility-homie")?.checked ? "homie" : "private",
        payment: task.payment && task.payment.isPaymentTask
          ? {
            ...task.payment,
            paid: Boolean(qs("#task-detail-paid-toggle")?.checked),
            paidAt: qs("#task-detail-paid-toggle")?.checked ? nowISO() : null
          }
          : task.payment
      });
      const check = validateEvent(payload);
      if (!check.valid) {
        showToast(`Error: ${check.errors[0]}`, "error");
        return;
      }
      if (!commitTaskEditV2(task, payload)) return;
      if (task.payment && task.payment.isPaymentTask && task.payment.paid) {
        task.status = "done";
      }
      addAuditLog("UPDATE_TASK", "task", task.id, `Tarea actualizada desde detalle: ${task.title}.`);
      closeTaskDetailModal();
      renderAll();
      showToast("Guardado ✅");
    });
  }
  const taskDetailDeleteBtn = qs("#task-detail-delete-btn");
  if (taskDetailDeleteBtn) {
    taskDetailDeleteBtn.addEventListener("click", () => {
      const taskId = qs("#task-detail-id")?.value || "";
      const task = state.tasks.find((item) => item.id === taskId);
      if (!task) return;
      if (!guardPermission("tasks.edit", "No tienes permiso para eliminar tareas.")) {
        return;
      }
      if (task.category === "derived") {
        showToast("Error: las tareas derivadas se gestionan desde su módulo de origen.", "error");
        return;
      }
      state.tasks = state.tasks.filter((item) => item.id !== taskId);
      closeTaskDetailModal();
      renderAll();
      showToast("Guardado ✅");
    });
  }
  const taskDetailCloseBtn = qs("#task-detail-close-btn");
  if (taskDetailCloseBtn) {
    taskDetailCloseBtn.addEventListener("click", () => closeTaskDetailModal());
  }
  syncTaskDateTimes("task-detail");

  qs("#inventory-form").addEventListener("submit", (event) => {
    event.preventDefault();
    if (!guardPermission("inventory.edit", "No tienes permiso para editar inventario.")) {
      return;
    }
    const id = qs("#inventory-id").value.trim();
    const name = qs("#inventory-name").value.trim();
    const category = qs("#inventory-category").value.trim();
    const quantity = Number(qs("#inventory-quantity").value) || 0;
    const unit = qs("#inventory-unit").value.trim();
    const minQuantity = Number(qs("#inventory-min").value) || 0;
    const reserveQuantity = Number(qs("#inventory-reserve")?.value || 0) || 0;
    const lastPurchasePrice = Number(qs("#inventory-last-price")?.value || 0) || 0;
    const preferredStore = qs("#inventory-store")?.value.trim() || "";
    const notes = qs("#inventory-notes")?.value.trim() || "";

    if (!name) return;

    if (id) {
      const item = state.inventory.find((i) => i.id === id);
      if (item) {
        item.name = name;
        item.category = category;
        item.quantity = quantity;
        item.unit = unit;
        item.minQuantity = minQuantity;
        item.reserveQuantity = reserveQuantity;
        item.lastPurchasePrice = lastPurchasePrice;
        item.estimatedCurrentPrice = lastPurchasePrice || item.estimatedCurrentPrice || 0;
        item.preferredStore = preferredStore;
        item.notes = notes;
      }
    } else {
      state.inventory.push(normalizeInventoryItem({
        id: generateId("i"),
        name,
        category,
        quantity,
        unit,
        minQuantity,
        reserveQuantity,
        lastPurchasePrice,
        estimatedCurrentPrice: lastPurchasePrice,
        preferredStore,
        notes
      }));
    }

    event.target.reset();
    qs("#inventory-id").value = "";
    renderAll();
    showToast("Guardado ✅");
  });

  qs("#shopping-form").addEventListener("submit", (event) => {
    event.preventDefault();
    if (!guardPermission("inventory.edit", "No tienes permiso para editar compras.")) {
      return;
    }
    const name = qs("#shopping-name").value.trim();
    const quantity = Number(qs("#shopping-quantity").value) || 0;
    const unit = qs("#shopping-unit").value.trim();
    const estimatedPrice = Number(qs("#shopping-estimated-price").value) || 0;
    const linkedInventoryId = qs("#shopping-inventory-link")?.value || "";
    const linkedBudgetId = qs("#shopping-budget-compare")?.value || "";

    if (!name) return;

    const list = getMainShoppingList();
    list.items.push({
      id: generateId("sl-item"),
      name,
      quantity,
      unit,
      estimatedPrice,
      linkedInventoryId,
      linkedBudgetId,
      done: false
    });

    event.target.reset();
    renderAll();
    showToast("Guardado ✅");
  });

  const shoppingInventoryLink = qs("#shopping-inventory-link");
  if (shoppingInventoryLink) {
    shoppingInventoryLink.addEventListener("change", () => {
      const item = state.inventory.find((inventoryItem) => inventoryItem.id === shoppingInventoryLink.value);
      if (!item) return;
      if (qs("#shopping-name")) qs("#shopping-name").value = item.name || "";
      if (qs("#shopping-unit")) qs("#shopping-unit").value = item.unit || "";
      if (qs("#shopping-estimated-price")) qs("#shopping-estimated-price").value = item.estimatedCurrentPrice || item.lastPurchasePrice || "";
    });
  }

  qs("#plant-form").addEventListener("submit", (event) => {
    event.preventDefault();
    if (!guardPermission("care.edit", "Este perfil no puede editar cuidados.")) return;
    const id = qs("#plant-id").value.trim();
    const name = qs("#plant-name").value.trim();
    const location = qs("#plant-location").value.trim();
    const waterEveryDays = Number(qs("#plant-water").value) || 0;
    const lastWatered = qs("#plant-last").value || "";

    if (!name) return;

    if (id) {
      const plant = state.plants.find((p) => p.id === id);
      if (plant) {
        plant.name = name;
        plant.location = location;
        plant.waterEveryDays = waterEveryDays;
        plant.lastWatered = lastWatered;
      }
    } else {
      state.plants.push({
        id: generateId("pl"),
        name,
        location,
        waterEveryDays,
        lastWatered
      });
    }

    event.target.reset();
    qs("#plant-id").value = "";
    renderAll();
    showToast("Guardado ✅");
  });

  qs("#pet-form").addEventListener("submit", (event) => {
    event.preventDefault();
    if (!guardPermission("care.edit", "Este perfil no puede editar cuidados.")) return;
    const id = qs("#pet-id").value.trim();
    const name = qs("#pet-name").value.trim();
    const type = qs("#pet-type").value;
    const feedingInfo = qs("#pet-feeding").value.trim();
    const feedingTimes = parseFeedingTimesV2(qs("#pet-feeding-times-v2").value);
    const vet = qs("#pet-vet").value.trim();
    const vaccineDate = qs("#pet-vaccine-date")?.value || "";
    const groomingDate = qs("#pet-grooming-date")?.value || "";
    const notes = qs("#pet-notes").value.trim();

    if (!name) return;

    if (id) {
      const pet = state.pets.find((p) => p.id === id);
      if (pet) {
        pet.name = name;
        pet.type = type;
        pet.feedingInfo = feedingInfo;
        pet.feedingTimes = feedingTimes;
        pet.vet = vet;
        pet.vaccineDate = vaccineDate;
        pet.groomingDate = groomingDate;
        pet.notes = notes;
      }
    } else {
      state.pets.push({
        id: generateId("pet"),
        name,
        type,
        feedingInfo,
        feedingTimes,
        vet,
        vaccineDate,
        groomingDate,
        notes
      });
    }

    event.target.reset();
    qs("#pet-id").value = "";
    renderAll();
    showToast("Guardado ✅");
  });

  qs("#note-linked-entity-type")?.addEventListener("change", () => {
    syncNoteLinkedEntityOptions("");
  });

  qs("#note-form").addEventListener("submit", (event) => {
    event.preventDefault();
    if (!guardPermission("notes.edit", "No tienes permiso para editar notas.")) {
      return;
    }
    const id = qs("#note-id").value.trim();
    const title = qs("#note-title").value.trim();
    const content = qs("#note-content").value.trim();
    const tags = qs("#note-tags").value.trim();
    const visibility = qs("#note-visibility")?.value || "homie";
    const linkedProfiles = Array.from(qs("#note-linked-profiles")?.selectedOptions || []).map((option) => option.value).filter(Boolean);
    const linkedRoles = Array.from(qs("#note-linked-roles")?.selectedOptions || []).map((option) => normalizeRole(option.value)).filter(Boolean);
    const linkedEntityType = qs("#note-linked-entity-type")?.value || "";
    const linkedEntityId = qs("#note-linked-entity")?.value || "";
    const linkedEntity = linkedEntityType && linkedEntityId
      ? { type: linkedEntityType, id: linkedEntityId, label: getNoteLinkedEntityLabel(linkedEntityType, linkedEntityId) }
      : null;

    if (!title) return;

    if (id) {
      const note = state.notes.find((n) => n.id === id);
      if (note && canViewNote(note)) {
        note.title = title;
        note.content = content;
        note.tags = tags;
        note.visibility = visibility;
        note.linkedProfiles = linkedProfiles;
        note.linkedRoles = linkedRoles;
        note.linkedEntity = linkedEntity;
        note.updatedAt = nowISO();
      }
    } else {
      state.notes.push({
        id: generateId("n"),
        createdBy: securityState.currentUser?.userId || activeProfileId,
        title,
        content,
        tags,
        visibility,
        linkedProfiles,
        linkedRoles,
        linkedEntity,
        pinned: false,
        createdAt: nowISO(),
        updatedAt: nowISO()
      });
    }

    event.target.reset();
    qs("#note-id").value = "";
    if (qs("#note-linked-entity-type")) qs("#note-linked-entity-type").value = "";
    syncNoteLinkedEntityOptions("");
    activateNotesView("list");
    renderAll();
    showToast("Guardado ✅");
  });

  qs("#budget-form").addEventListener("submit", (event) => {
    event.preventDefault();
    if (!guardPermission("finance.addExpense", "No tienes permiso para crear presupuestos.")) {
      return;
    }
    const month = qs("#budget-month").value || financeState.budgetMonth;
    const title = qs("#budget-title")?.value.trim() || "";
    const category = qs("#budget-category").value.trim();
    const amount = Number(qs("#budget-amount").value) || 0;
    const monthRange = getMonthDateRange(month);
    const startDate = qs("#budget-start-date")?.value || monthRange.start;
    const endDate = qs("#budget-end-date")?.value || monthRange.end;
    const renewal = qs("#budget-renewal")?.value || "none";
    const scope = qs("#budget-scope").value || "household";
    const ownerId = scope === "personal" ? qs("#budget-owner").value : "";

    if (!category || amount <= 0) return;
    if (scope === "personal" && !ownerId) return;
    if (dateValue(endDate) < dateValue(startDate)) {
      showToast("Error: la fecha final debe ser posterior al inicio.", "error");
      return;
    }

    state.budgets.push(normalizeBudget({
      id: generateId("budget"),
      title: title || category,
      month,
      category,
      amount,
      startDate,
      endDate,
      renewal,
      scope,
      ownerId
    }));

    event.target.reset();
    qs("#budget-month").value = month;
    if (qs("#budget-start-date")) qs("#budget-start-date").value = "";
    if (qs("#budget-end-date")) qs("#budget-end-date").value = "";
    financeState.budgetMonth = month;
    renderAll();
    showToast("Guardado ✅");
  });

  qs("#expense-form").addEventListener("submit", (event) => {
    event.preventDefault();
    if (!guardPermission("finance.addExpense", "No tienes permiso para registrar gastos.")) {
      return;
    }
    const amount = Number(qs("#expense-amount").value) || 0;
    const category = qs("#expense-category").value.trim();
    const date = qs("#expense-date").value || todayISO();
    const scope = qs("#expense-scope").value || "household";
    const ownerId = scope === "personal" ? qs("#expense-owner").value : "";
    const note = qs("#expense-note").value.trim();

    if (!category || amount <= 0) return;
    if (scope === "personal" && !ownerId) return;
    const month = monthKeyFromDate(date);
    const linkedBudget = state.budgets.find(
      (budget) =>
        !budget.archived &&
        isDateBetween(date, budget.startDate || getMonthDateRange(month).start, budget.endDate || getMonthDateRange(month).end) &&
        normalizeNameKey(budget.category) === normalizeNameKey(category) &&
        (budget.scope || "household") === scope &&
        (scope !== "personal" || budget.ownerId === ownerId)
    );

    state.expenses.push({
      id: generateId("exp"),
      amount,
      category,
      date,
      note,
      scope,
      ownerId,
      presupuestoId: linkedBudget ? linkedBudget.id : ""
    });

    event.target.reset();
    renderAll();
    showToast("Guardado ✅");
  });

  qs("#income-form").addEventListener("submit", (event) => {
    event.preventDefault();
    if (!guardPermission("finance.addIncome", "No tienes permiso para registrar entradas.")) {
      return;
    }
    const amount = Number(qs("#income-amount").value) || 0;
    const date = qs("#income-date").value || todayISO();
    const source = qs("#income-source").value.trim();
    const scope = qs("#income-scope").value || "household";
    const ownerId = scope === "personal" ? qs("#income-owner").value : "";
    const showInCalendar = Boolean(qs("#income-show-calendar")?.checked);

    if (!source || amount <= 0) return;
    if (scope === "personal" && !ownerId) return;

    getEntries().push({
      id: generateId("inc"),
      amount,
      date,
      source,
      scope,
      ownerId,
      showInCalendar
    });

    event.target.reset();
    renderAll();
    showToast("Guardado ✅");
  });

  qs("#savings-form").addEventListener("submit", (event) => {
    event.preventDefault();
    if (!guardPermission("finance.addIncome", "No tienes permiso para crear metas de ahorro.")) {
      return;
    }
    const name = qs("#savings-name").value.trim();
    const targetAmount = Number(qs("#savings-target").value) || 0;
    const currentAmount = Number(qs("#savings-current").value) || 0;

    if (!name || targetAmount <= 0) return;

    state.savingsGoals.push({
      id: generateId("save"),
      name,
      targetAmount,
      currentAmount
    });

    event.target.reset();
    renderAll();
    showToast("Guardado ✅");
  });

  qs("#savings-contribute-form").addEventListener("submit", (event) => {
    event.preventDefault();
    if (!guardPermission("finance.addIncome", "No tienes permiso para registrar ahorros.")) {
      return;
    }
    const goalId = qs("#savings-select").value;
    const amount = Number(qs("#savings-amount").value) || 0;
    if (!goalId || amount <= 0) return;
    const goal = state.savingsGoals.find((item) => item.id === goalId);
    if (!goal) return;
    goal.currentAmount = Number(goal.currentAmount) + amount;
    event.target.reset();
    renderAll();
    showToast("Guardado ✅");
  });

  qs("#shared-expense-form").addEventListener("submit", (event) => {
    event.preventDefault();
    if (!guardPermission("finance.editSharedExpense", "No tienes permiso para editar gastos compartidos.")) {
      return;
    }
    const id = qs("#shared-expense-id").value.trim();
    const name = qs("#shared-expense-name").value.trim();
    const totalAmount = Number(qs("#shared-expense-total").value) || 0;
    const splitRule = qs("#shared-expense-split").value;
    const schedule = qs("#shared-expense-schedule").value;
    const dueDay = Number(qs("#shared-expense-due-day").value) || "";
    const part1Day = Number(qs("#shared-expense-part1-day").value) || "";
    const part1Amount = Number(qs("#shared-expense-part1-amount").value) || 0;
    const part2Day = Number(qs("#shared-expense-part2-day").value) || "";
    const assigneeRule = qs("#shared-expense-assignee").value;
    const ownerId = qs("#shared-expense-owner").value;

    if (!name || totalAmount <= 0) return;
    if (schedule === "single" && (dueDay < 1 || dueDay > 31)) return;
    if (schedule === "two-part") {
      if (part1Day < 1 || part1Day > 31) return;
      if (part2Day < 1 || part2Day > 31) return;
      if (part1Amount <= 0) return;
    }

    const customSplits = {};
    qsa("#shared-expense-custom input[data-roommate]").forEach((input) => {
      const roommateId = input.dataset.roommate;
      const value = Number(input.value) || 0;
      if (value > 0) {
        customSplits[roommateId] = value;
      }
    });

    const payload = {
      id: id || generateId("shared"),
      name,
      totalAmount,
      recurrence: "monthly",
      splitRule,
      customSplits,
      schedule: {
        type: schedule,
        dueDay,
        part1Day,
        part1Amount,
        part2Day
      },
      assigneeRule,
      ownerId
    };

    if (id) {
      const existing = state.sharedExpenses.find((item) => item.id === id);
      if (existing) {
        Object.assign(existing, payload);
      }
    } else {
      state.sharedExpenses.push(payload);
    }

    event.target.reset();
    qs("#shared-expense-id").value = "";
    renderAll();
    showToast("Guardado ✅");
  });

  const agendaForm = qs("#agenda-form");
  if (agendaForm) {
    agendaForm.addEventListener("submit", (event) => {
      event.preventDefault();
    });
  }

  const calendarForm = qs("#calendar-form");
  if (calendarForm) {
    calendarForm.addEventListener("submit", (event) => {
      event.preventDefault();
    });
  }
}

function setupListActions() {
  document.body.addEventListener("click", (event) => {
    const focusBtn = event.target.closest("button[data-action='empty-focus']");
    if (!focusBtn) return;
    focusForm(focusBtn.dataset.target);
  });

  qs("#roommate-list").addEventListener("click", (event) => {
    const actionBtn = event.target.closest("button[data-action]");
    if (!actionBtn) return;
    const { action, id } = actionBtn.dataset;

    if (action === "edit-roommate") {
      const roommate = state.users.find((u) => u.id === id);
      if (!roommate) return;
      if (!canManageProfileActions(roommate)) {
        showToast("Error: no tienes permiso para editar este perfil.", "error");
        return;
      }
      qs("#roommate-id").value = roommate.id;
      qs("#roommate-name").value = roommate.name;
      const roleSelect = qs("#roommate-role");
      const roleCustom = qs("#roommate-role-custom");
      const presets = getRolePresets();
      if (roleSelect && roleCustom) {
        if (presets.includes(roommate.role)) {
          roleSelect.value = roommate.role;
          roleCustom.value = "";
        } else {
          roleSelect.value = "Custom";
          roleCustom.value = roommate.role || "";
        }
        syncRoleControlsUI();
      }
      const generatedBox = qs("#roommate-generated-pass");
      if (generatedBox) {
        generatedBox.textContent = "";
        generatedBox.classList.add("hidden");
      }
      activeRoommateId = roommate.id;
      ["#roommate-focus"].forEach((selector) => {
        const focusSelect = qs(selector);
        if (focusSelect) {
          focusSelect.value = roommate.id;
        }
      });
      renderResponsibilities();
      renderRoommateTasks();
      renderCalendar();
      renderAgendaDay();
    }

    if (action === "delete-roommate") {
      const target = state.users.find((u) => u.id === id);
      if (!target) return;
      if (!canManageProfileActions(target)) {
        showToast("Error: no tienes permiso para eliminar este perfil.", "error");
        return;
      }
      if (normalizeRoleSlug(target.role) === "owner") {
        showToast("Error: no puedes eliminar el owner principal.", "error");
        return;
      }
      const ok = confirm(`Eliminar perfil ${target.name}? Esta accion tambien revoca su acceso por clave.`);
      if (!ok) return;
      state.users = state.users.filter((u) => u.id !== id);
      state.tasks.forEach((task) => {
        if (task.assignedToRoommateId === id) {
          task.assignedToRoommateId = "";
          task.updatedAt = nowISO();
        }
      });
      if (securityState.envelope) {
        securityState.envelope.keyrings = securityState.envelope.keyrings.filter((item) => item.userId !== id);
        securityState.envelope.users = securityState.envelope.users.filter((item) => item.userId !== id);
      }
      if (activeRoommateId === id) {
        activeRoommateId = "";
      }
      if (activeProfileId === id) {
        activeProfileId = "";
        activeProfileId = getActiveProfileId();
        persistActiveProfile();
      }
      addAuditLog("DELETE_USER", "user", id, `Usuario eliminado: ${target.name}.`);
      if (securityState.envelope && securityState.dekKey && securityState.unlocked) {
        syncEnvelopeDataFromState().then(() => persistEncryptedEnvelope());
      }
      renderAll();
    }
  });

  qs("#role-permissions").addEventListener("click", (event) => {
    const actionBtn = event.target.closest("button[data-action='save-permissions']");
    if (!actionBtn) return;
    if (!guardPermission("general.manageRoommates", "No tienes permiso para administrar roommates.")) {
      return;
    }
    const roommate = getActiveRoommate();
    if (!roommate) return;
    const ok = confirm(`Vas a actualizar permisos de ${roommate.name}. Confirmar?`);
    if (!ok) return;
    const selected = readPermissionChecklistValues();
    roommate.permissions = buildPermissionsFromChecklist(roommate.role, selected);
    addAuditLog("UPDATE_USER", "user", roommate.id, `Permisos actualizados para ${roommate.name}.`);
    renderAll();
    showToast("Guardado ✅");
  });

  qs("#service-table tbody").addEventListener("click", (event) => {
    const actionBtn = event.target.closest("button[data-action]");
    if (!actionBtn) return;
    const { action, id } = actionBtn.dataset;
    const [kind, rawId] = String(id || "").includes(":") ? String(id).split(":") : ["servicio", id];

    if (action === "edit-service") {
      if (kind !== "servicio") return;
      const service = state.services.find((s) => s.id === rawId);
      if (!service) return;
      populateServiceForm(service);
    }

    if (action === "delete-service") {
      if (!guardPermission("finance.editSharedExpense", "No tienes permiso para eliminar gastos.")) {
        return;
      }
      deleteUnifiedGasto(kind, rawId);
      renderAll();
    }
  });

  qs("#expense-list").addEventListener("click", (event) => {
    const actionBtn = event.target.closest("button[data-action]");
    if (!actionBtn) return;
    const { action, id } = actionBtn.dataset;
    const [kind, rawId] = String(id || "").includes(":") ? String(id).split(":") : ["servicio", id];

    if (action === "edit-service") {
      if (kind !== "servicio") return;
      const service = state.services.find((s) => s.id === rawId);
      if (!service) return;
      populateServiceForm(service);
      activateFinanceExpenseView("general");
      qs("#service-form")?.scrollIntoView({ behavior: "smooth", block: "start" });
    }

    if (action === "delete-service") {
      if (!guardPermission("finance.editSharedExpense", "No tienes permiso para eliminar gastos.")) {
        return;
      }
      deleteUnifiedGasto(kind, rawId);
      renderAll();
    }
  });

  qs("#abono-table tbody").addEventListener("click", (event) => {
    const actionBtn = event.target.closest("button[data-action]");
    if (!actionBtn) return;
    const { action, id } = actionBtn.dataset;

    if (action === "delete-abono") {
      if (!guardPermission("finance.addExpense", "No tienes permiso para eliminar abonos.")) {
        return;
      }
      const abonos = getAbonos();
      const abono = abonos.find((p) => p.id === id);
      state.abonos = abonos.filter((p) => p.id !== id);
      if (abono?.targetType === "meta") {
        const goal = state.savingsGoals.find((item) => item.id === abono.targetId);
        if (goal) {
          goal.currentAmount = Math.max(0, Number(goal.currentAmount || 0) - Number(abono.monto || 0));
        }
      }
      if (abono && abono.taskId) {
        const stillLinked = getAbonos().some((p) => p.taskId === abono.taskId);
        const task = state.tasks.find((t) => t.id === abono.taskId);
        if (task && !stillLinked) {
          setTaskStatus(task, "todo");
        }
      }
      renderAll();
    }
  });

  qs("#inventory-table tbody").addEventListener("click", (event) => {
    const actionBtn = event.target.closest("button[data-action]");
    if (!actionBtn) return;
    const { action, id } = actionBtn.dataset;
    const item = state.inventory.find((i) => i.id === id);
    if (!item) return;

    if (action === "edit-inventory") {
      if (!guardPermission("inventory.edit", "No tienes permiso para editar inventario.")) {
        return;
      }
      qs("#inventory-id").value = item.id;
      qs("#inventory-name").value = item.name;
      qs("#inventory-category").value = item.category || "";
      qs("#inventory-quantity").value = item.quantity || 0;
      qs("#inventory-unit").value = item.unit || "";
      qs("#inventory-min").value = item.minQuantity || 0;
      if (qs("#inventory-reserve")) qs("#inventory-reserve").value = item.reserveQuantity || 0;
      if (qs("#inventory-last-price")) qs("#inventory-last-price").value = item.lastPurchasePrice || item.estimatedCurrentPrice || 0;
      if (qs("#inventory-store")) qs("#inventory-store").value = item.preferredStore || "";
      if (qs("#inventory-notes")) qs("#inventory-notes").value = item.notes || "";
    }

    if (action === "to-shopping") {
      if (!guardPermission("inventory.edit", "No tienes permiso para editar compras.")) {
        return;
      }
      const list = getMainShoppingList();
      list.items.push({
        id: generateId("sl-item"),
        name: item.name,
        quantity: Math.max(1, Number(item.reserveQuantity || item.minQuantity || 1) - Number(item.quantity || 0)),
        unit: item.unit || "",
        estimatedPrice: Number(item.estimatedCurrentPrice || item.lastPurchasePrice || 0),
        linkedInventoryId: item.id,
        done: false
      });
      renderAll();
    }

    if (action === "create-inventory-task") {
      if (!guardPermission("tasks.create", "No tienes permiso para crear tareas.")) {
        return;
      }
      upsertDerivedTask({
        title: `Comprar ${item.name}`,
        notes: `Stock bajo (${item.quantity || 0}${item.unit ? ` ${item.unit}` : ""}, mínimo ${item.minQuantity || 0}).`,
        dueDate: todayISO(),
        allDay: true,
        assignees: getDefaultOwnerId() ? [getDefaultOwnerId()] : [],
        recurrence: "none",
        domain: "inventory",
        refId: item.id,
        refType: "inventory-low-stock"
      });
      renderAll();
      showToast("Tarea de reposición creada ✅");
    }

    if (action === "delete-inventory") {
      if (!guardPermission("inventory.edit", "No tienes permiso para editar inventario.")) {
        return;
      }
      state.inventory = state.inventory.filter((i) => i.id !== id);
      renderAll();
    }
  });

  qs("#shopping-list").addEventListener("change", (event) => {
    const target = event.target;
    if (!target.matches("input[data-action='toggle-shopping']")) return;
    const { id } = target.dataset;
    if (!guardPermission("inventory.edit", "No tienes permiso para editar compras.")) {
      target.checked = !target.checked;
      return;
    }
    const list = getMainShoppingList();
    const item = list.items.find((i) => i.id === id);
    if (item) {
      item.done = target.checked;
      renderAll();
    }
  });

  qs("#shopping-list").addEventListener("click", (event) => {
    const actionBtn = event.target.closest("button[data-action]");
    if (!actionBtn) return;
    const { action, id } = actionBtn.dataset;
    const list = getMainShoppingList();

    if (action === "delete-shopping") {
      if (!guardPermission("inventory.edit", "No tienes permiso para editar compras.")) {
        return;
      }
      list.items = list.items.filter((i) => i.id !== id);
      renderAll();
    }
  });

  qs("#shopping-clear").addEventListener("click", () => {
    if (!guardPermission("inventory.edit", "No tienes permiso para editar compras.")) {
      return;
    }
    const list = getMainShoppingList();
    list.items = list.items.filter((i) => !i.done);
    renderAll();
  });

  const createBudgetFromShoppingBtn = qs("#shopping-budget-create");
  if (createBudgetFromShoppingBtn) {
    createBudgetFromShoppingBtn.addEventListener("click", () => {
      if (!guardPermission("finance.addExpense", "No tienes permiso para crear presupuestos.")) {
        return;
      }
      const list = getMainShoppingList();
      const total = list.items.reduce((sum, item) => {
        return sum + getShoppingLineTotal(item);
      }, 0);
      if (total <= 0) {
        showToast("Error: agrega precios estimados en la lista.", "error");
        return;
      }
      const month = monthKeyFromDate(todayISO());
      const monthRange = getMonthDateRange(month);
      state.budgets.push(normalizeBudget({
        id: generateId("budget"),
        title: "Presupuesto de comida",
        month,
        category: "Comida/Super",
        amount: total,
        startDate: monthRange.start,
        endDate: monthRange.end,
        renewal: "monthly",
        scope: "household",
        ownerId: ""
      }));
      renderAll();
      showToast("Guardado ✅");
    });
  }

  const compareBudgetSelect = qs("#shopping-budget-compare");
  if (compareBudgetSelect) {
    compareBudgetSelect.addEventListener("change", () => {
      updateShoppingBudgetComparison();
    });
  }

  const applyShoppingExpenseBtn = qs("#shopping-apply-expense");
  if (applyShoppingExpenseBtn) {
    applyShoppingExpenseBtn.addEventListener("click", () => {
      if (!guardPermission("finance.addExpense", "No tienes permiso para confirmar compras.")) {
        return;
      }
      const purchasedItems = getPurchasedShoppingItems();
      if (purchasedItems.length === 0) {
        showToast("Error: marca como comprados los items que quieres confirmar.", "error");
        return;
      }
      const expense = createExpenseFromShoppingItems(purchasedItems);
      applyShoppingItemsToInventory(purchasedItems);
      const list = getMainShoppingList();
      list.items = (list.items || []).filter((item) => !item.done);
      if (expense) {
        addAuditLog("CREATE_EXPENSE", "expense", expense.id, `Compra convertida en gasto: ${formatAmount(expense.amount)}.`);
      }
      renderAll();
      showToast("Compra confirmada ✅");
    });
  }

  const updateInventoryFromShoppingBtn = qs("#shopping-update-inventory");
  if (updateInventoryFromShoppingBtn) {
    updateInventoryFromShoppingBtn.addEventListener("click", () => {
      if (!guardPermission("inventory.edit", "No tienes permiso para actualizar inventario.")) {
        return;
      }
      const purchasedItems = getPurchasedShoppingItems();
      if (purchasedItems.length === 0) {
        showToast("Error: marca items comprados para actualizar inventario.", "error");
        return;
      }
      applyShoppingItemsToInventory(purchasedItems);
      const list = getMainShoppingList();
      list.items = (list.items || []).filter((item) => !item.done);
      renderAll();
      showToast("Inventario actualizado ✅");
    });
  }

  qs("#plant-list").addEventListener("click", (event) => {
    const actionBtn = event.target.closest("button[data-action]");
    if (!actionBtn) return;
    const { action, id } = actionBtn.dataset;
    const plant = state.plants.find((p) => p.id === id);
    if (!plant) return;
    if (!guardPermission(action === "water-plant" ? "care.complete" : "care.edit", "Este perfil no puede realizar esta acción.")) return;

    if (action === "edit-plant") {
      qs("#plant-id").value = plant.id;
      qs("#plant-name").value = plant.name;
      qs("#plant-location").value = plant.location || "";
      qs("#plant-water").value = plant.waterEveryDays || 0;
      qs("#plant-last").value = plant.lastWatered || "";
    }

    if (action === "water-plant") {
      recordCareV2("plant", plant, "Riego", todayISO());
      plant.lastWatered = todayISO();
      renderAll();
    }

    if (action === "delete-plant") {
      state.plants = state.plants.filter((p) => p.id !== id);
      renderAll();
    }
  });

  qs("#pet-list").addEventListener("click", (event) => {
    const actionBtn = event.target.closest("button[data-action]");
    if (!actionBtn) return;
    const { action, id } = actionBtn.dataset;
    const pet = state.pets.find((p) => p.id === id);
    if (!pet) return;
    if (!guardPermission(action === "water-plant" ? "care.complete" : "care.edit", "Este perfil no puede realizar esta acción.")) return;

    if (action === "edit-pet") {
      qs("#pet-id").value = pet.id;
      qs("#pet-name").value = pet.name;
      qs("#pet-type").value = pet.type || "Otro";
      qs("#pet-feeding").value = pet.feedingInfo || "";
      qs("#pet-feeding-times-v2").value = (pet.feedingTimes || []).join(", ");
      qs("#pet-vet").value = pet.vet || "";
      if (qs("#pet-vaccine-date")) qs("#pet-vaccine-date").value = pet.vaccineDate || "";
      if (qs("#pet-grooming-date")) qs("#pet-grooming-date").value = pet.groomingDate || "";
      qs("#pet-notes").value = pet.notes || "";
    }

    if (action === "delete-pet") {
      state.pets = state.pets.filter((p) => p.id !== id);
      renderAll();
    }
  });

  qs("#section-notes").addEventListener("click", (event) => {
    const actionBtn = event.target.closest("button[data-action]");
    if (!actionBtn) return;
    const { action, id } = actionBtn.dataset;
    const note = state.notes.find((n) => n.id === id);
    if (!note || !canViewNote(note)) return;

    if (action === "edit-note") {
      if (!guardPermission("notes.edit", "No tienes permiso para editar notas.")) {
        return;
      }
      qs("#note-id").value = note.id;
      qs("#note-title").value = note.title;
      qs("#note-content").value = note.content || "";
      qs("#note-tags").value = note.tags || "";
      if (qs("#note-visibility")) qs("#note-visibility").value = note.visibility || "homie";
      setMultiSelectValues("#note-linked-profiles", note.linkedProfiles || []);
      setMultiSelectValues("#note-linked-roles", note.linkedRoles || []);
      if (qs("#note-linked-entity-type")) qs("#note-linked-entity-type").value = note.linkedEntity?.type || "";
      syncNoteLinkedEntityOptions(note.linkedEntity?.id || "");
      activateNotesView("create");
      qs("#note-form")?.scrollIntoView({ behavior: "smooth", block: "start" });
    }

    if (action === "delete-note") {
      if (!guardPermission("notes.edit", "No tienes permiso para editar notas.")) {
        return;
      }
      state.notes = state.notes.filter((n) => n.id !== id);
      renderAll();
    }
    if (action === "toggle-pin-note") {
      if (!guardPermission("notes.edit", "No tienes permiso para editar notas.")) {
        return;
      }
      note.pinned = !note.pinned;
      note.updatedAt = nowISO();
      renderAll();
    }
  });

  qs("#roommate-task-list").addEventListener("click", (event) => {
    const actionBtn = event.target.closest("button[data-action]");
    if (!actionBtn) return;
    const { action, id } = actionBtn.dataset;
    const task = state.tasks.find((item) => item.id === id);
    if (!task) return;
    if (action === "done-roommate-task") {
      if (!guardPermission("tasks.complete", "No tienes permiso para completar tareas.")) {
        return;
      }
      if (!completeTaskFromUIV2(task, actionBtn.dataset.date)) return;
      addAuditLog("COMPLETE_TASK", "task", task.id, `Tarea completada: ${task.title}.`);
      renderAll();
    }
  });

  qs("#agenda-task-list").addEventListener("click", (event) => {
    const actionBtn = event.target.closest("button[data-action]");
    if (!actionBtn) return;
    const { action, id, date } = actionBtn.dataset;
    if (action === "new-task-on-date") {
      openTaskCreatePanel(date || todayISO());
      return;
    }
    if (action === "open-task-detail") {
      openTaskDetailModal(id, actionBtn.dataset.date);
      return;
    }
    const task = state.tasks.find((item) => item.id === id);
    if (!task) return;
    if (action === "done-agenda-task") {
      if (!guardPermission("tasks.complete", "No tienes permiso para completar tareas.")) {
        return;
      }
      if (!completeTaskFromUIV2(task, date)) return;
      addAuditLog("COMPLETE_TASK", "task", task.id, `Tarea completada desde agenda: ${task.title}.`);
      renderAll();
    }
    if (action === "delete-agenda-task") {
      if (!guardPermission("tasks.edit", "No tienes permiso para eliminar tareas.")) {
        return;
      }
      if (task.source && (task.source.kind !== "manual" || task.category === "derived")) {
        alert("Solo las tareas manuales se pueden eliminar aqui.");
        return;
      }
      state.tasks = state.tasks.filter((item) => item.id !== id);
      renderAll();
    }
  });

  qs("#budget-list").addEventListener("click", (event) => {
    const actionBtn = event.target.closest("button[data-action]");
    if (!actionBtn) return;
    const { action, id } = actionBtn.dataset;
    if (action.startsWith("renew-budget") || action.startsWith("move-budget") || action === "archive-budget" || action === "delete-budget") {
      if (!guardPermission("finance.addExpense", "No tienes permiso para modificar presupuestos.")) {
        return;
      }
    }
    const budget = state.budgets.find((item) => item.id === id);
    if (!budget) return;
    if (action === "delete-budget") {
      state.budgets = state.budgets.filter((item) => item.id !== id);
      renderAll();
      return;
    }
    if (action === "renew-budget-zero" || action === "renew-budget-leftover") {
      renewBudget(budget, action === "renew-budget-leftover" ? "leftover" : "zero");
      renderAll();
      showToast("Presupuesto renovado ✅");
      return;
    }
    if (action === "archive-budget") {
      budget.archived = true;
      budget.updatedAt = nowISO();
      renderAll();
      showToast("Presupuesto cerrado ✅");
      return;
    }
    if (action === "move-budget-leftover-goal") {
      const metrics = getBudgetMetrics(budget);
      const amount = Math.max(0, metrics.remaining);
      if (amount <= 0) return;
      if (state.savingsGoals.length === 0) {
        showToast("Error: primero crea una meta financiera.", "error");
        return;
      }
      const goalLabel = window.prompt(`Mover ${formatAmount(amount)} a cuál meta? Escribe el nombre exacto:\n${state.savingsGoals.map((goal) => `- ${goal.name}`).join("\n")}`);
      const goal = state.savingsGoals.find((item) => normalizeNameKey(item.name) === normalizeNameKey(goalLabel));
      if (!goal) return;
      goal.currentAmount = Number(goal.currentAmount || 0) + amount;
      budget.archived = true;
      budget.updatedAt = nowISO();
      renderAll();
      showToast("Sobrante movido a meta ✅");
      return;
    }
    if (action === "move-budget-leftover-budget") {
      const metrics = getBudgetMetrics(budget);
      const amount = Math.max(0, metrics.remaining);
      if (amount <= 0) return;
      const candidates = state.budgets.filter((item) => item.id !== budget.id && !item.archived);
      if (candidates.length === 0) {
        showToast("Error: no hay otro presupuesto activo.", "error");
        return;
      }
      const targetLabel = window.prompt(`Mover ${formatAmount(amount)} a cuál presupuesto? Escribe el nombre exacto:\n${candidates.map((item) => `- ${item.title || item.category}`).join("\n")}`);
      const target = candidates.find((item) => normalizeNameKey(item.title || item.category) === normalizeNameKey(targetLabel));
      if (!target) return;
      target.amount = Number(target.amount || 0) + amount;
      target.updatedAt = nowISO();
      budget.archived = true;
      budget.updatedAt = nowISO();
      renderAll();
      showToast("Sobrante movido a presupuesto ✅");
    }
  });

  qs("#income-list").addEventListener("click", (event) => {
    const actionBtn = event.target.closest("button[data-action]");
    if (!actionBtn) return;
    const { action, id } = actionBtn.dataset;
    if (action === "delete-income") {
      if (!guardPermission("finance.addIncome", "No tienes permiso para eliminar entradas.")) {
        return;
      }
      state.entries = getEntries().filter((item) => item.id !== id);
      renderAll();
    }
  });

  qs("#savings-list").addEventListener("click", (event) => {
    const actionBtn = event.target.closest("button[data-action]");
    if (!actionBtn) return;
    const { action, id } = actionBtn.dataset;
    if (action === "delete-savings") {
      if (!guardPermission("finance.addIncome", "No tienes permiso para eliminar metas.")) {
        return;
      }
      state.savingsGoals = state.savingsGoals.filter((item) => item.id !== id);
      state.abonos = getAbonos().filter((item) => !(item.targetType === "meta" && item.targetId === id));
      renderAll();
    }
  });

  qs("#shared-expense-list").addEventListener("click", (event) => {
    const actionBtn = event.target.closest("button[data-action]");
    if (!actionBtn) return;
    const { action, id } = actionBtn.dataset;
    const expense = state.sharedExpenses.find((item) => item.id === id);
    if (!expense) return;

    if (action === "edit-shared-expense") {
      qs("#shared-expense-id").value = expense.id;
      qs("#shared-expense-name").value = expense.name;
      qs("#shared-expense-total").value = expense.totalAmount;
      qs("#shared-expense-split").value = expense.splitRule || "equal";
      qs("#shared-expense-schedule").value = expense.schedule && expense.schedule.type ? expense.schedule.type : "single";
      qs("#shared-expense-due-day").value = expense.schedule ? expense.schedule.dueDay || "" : "";
      qs("#shared-expense-part1-day").value = expense.schedule ? expense.schedule.part1Day || "" : "";
      qs("#shared-expense-part1-amount").value = expense.schedule ? expense.schedule.part1Amount || "" : "";
      qs("#shared-expense-part2-day").value = expense.schedule ? expense.schedule.part2Day || "" : "";
      qs("#shared-expense-assignee").value = expense.assigneeRule || "owner";
      qs("#shared-expense-owner").value = expense.ownerId || "";
      syncSharedExpenseControlsUI();
      renderSharedExpenseCustomSplits(expense.customSplits || {});
    }

    if (action === "delete-shared-expense") {
      if (!guardPermission("finance.editSharedExpense", "No tienes permiso para eliminar gastos compartidos.")) {
        return;
      }
      state.sharedExpenses = state.sharedExpenses.filter((item) => item.id !== id);
      state.abonos = getAbonos().filter((item) => !(item.targetType === "gastoCompartido" && item.targetId === id));
      state.tasks = state.tasks.filter(
        (task) => !(task.source && task.source.kind === "sharedExpense" && task.source.id === id)
      );
      renderAll();
    }
  });
}

function renderAll() {
  recurrenceCache.clear();
  if (!activeProfileId && state.activeProfileId) {
    activeProfileId = state.activeProfileId;
  }
  ensureDefaultDates();
  ensureFinanceTasks();
  syncAbonosToTasks();
  syncSharedExpenseTasksFromContributions();
  syncServiceContributionTasksFromAbonos();
  ensureTemplateTasksForToday();
  ensureTemplateTasksForUpcoming(7);
  ensureResponsibilitiesTasksForUpcoming(14);
  ensureLivingTasksForToday();
  ensureInventoryTasksForToday();
  syncProjectProgress();
  updateSelectOptions();
  syncRoommateFocus();
  syncActiveProfileFocus();
  syncDataSourceUI();
  syncSettingsUI();
  syncPermissionUI();
  syncFinanceScopeFields();
  renderDashboard();
  renderRoommates();
  renderRolePermissions();
  renderResponsibilities();
  renderRoommateTasks();
  renderCalendar();
  renderAgendaDay();
  renderFinanceDashboard();
  renderServices();
  renderAbonos();
  renderBudgets();
  renderExpenses();
  renderIncomes();
  renderSavings();
  renderSharedExpenses();
  renderTasks();
  renderProjects();
  renderResponsibilityTemplates();
  renderInventory();
  renderShopping();
  renderPlants();
  renderPets();
  renderNotes();
  syncGastosSnapshot();
  syncFinancialMovementsSnapshot();
  syncActionButtonsState();
  refreshAccessUI();
  refreshV2();
  persistIfEnabled();
}

function updateSelectOptions() {
  const userOptions = state.users.map((user) => ({ value: user.id, label: user.name }));
  const visibleProfileOptions = getVisibleProfilesForSession().map((user) => ({ value: user.id, label: user.name }));
  const serviceOptions = state.services.map((service) => ({ value: service.id, label: service.name }));
  const taskOptions = state.taskTemplates.map((task) => ({ value: task.id, label: task.title }));
  const sharedExpenseOptions = state.sharedExpenses.map((expense) => ({ value: expense.id, label: expense.name }));
  const savingsOptions = state.savingsGoals.map((goal) => ({ value: goal.id, label: goal.name }));
  const projectOptions = state.projects.map((project) => ({ value: project.id, label: project.title }));
  const inventoryOptions = state.inventory.map((item) => ({ value: item.id, label: item.name }));
  const monthKey = monthKeyFromDate(todayISO());
  const budgetOptions = state.budgets
    .filter((budget) => isBudgetActiveInMonth(budget, monthKey))
    .map((budget) => ({ value: budget.id, label: `${escapeHTML(budget.title || budget.category)} (${formatAmount(budget.amount)})` }));
  const categoryOptions = (state.categories || []).map((item) => ({ value: item, label: item }));
  const taskCategoryOptions = getTaskCategoryOptions();

  updateSelect("#service-payer", userOptions, "Sin asignar");
  updateMultiSelect("#task-assigned", userOptions);
  updateMultiSelect("#task-detail-assignees", userOptions);
  updateSelect("#task-filter-assignee", userOptions, "Todos");
  updateSelect("#task-filter-category", taskCategoryOptions, "Todas");
  updateMultiSelect("#note-linked-profiles", userOptions);
  updateSelect("#task-project", projectOptions, "Sin proyecto");
  updateMultiSelect("#project-assigned", userOptions);
  updateMultiSelect("#resp-assigned", userOptions);
  updateSelect("#project-category", taskCategoryOptions, "Sin categoría");
  updateSelect("#resp-category", taskCategoryOptions, "Sin categoría");
  updateSelect("#abono-roommate", userOptions, "Selecciona roommate");
  updateSelect("#abono-target", getAbonoTargets(), "Selecciona objetivo");
  updateSelect("#roommate-focus", visibleProfileOptions, "Selecciona perfil");
  updateSelect("#switch-profile-user", userOptions, "Selecciona perfil");
  updateSelect("#shared-expense-owner", userOptions, "Selecciona owner");
  updateSelect("#savings-select", savingsOptions, "Selecciona meta");
  updateSelect("#expense-owner", userOptions, "Selecciona persona");
  updateSelect("#income-owner", userOptions, "Selecciona persona");
  updateSelect("#budget-owner", userOptions, "Selecciona persona");
  updateSelect("#finance-person", userOptions, "Todas");
  updateSelect("#shopping-budget-compare", budgetOptions, "Comparar con presupuesto");
  updateSelect("#shopping-inventory-link", inventoryOptions, "Sin vínculo");
  updateSelect("#service-category", categoryOptions, "Seleccionar categoría");
  updateSelect("#task-category", taskCategoryOptions, "Sin categoría");
  updateSelect("#task-detail-category", taskCategoryOptions, "Sin categoría");
  syncNoteLinkedEntityOptions();

  const datalist = qs("#budget-categories");
  if (datalist) {
    const categories = Array.from(new Set([...(state.categories || []), ...state.budgets.map((budget) => budget.category)])).filter(Boolean);
    setSafeHTML(datalist, categories.map((category) => `<option value="${category}"></option>`).join(""));
  }
}

function getNoteLinkedEntityOptions(type) {
  if (type === "task") {
    return state.tasks.slice(0, 80).map((task) => ({ value: task.id, label: task.title || "Tarea" }));
  }
  if (type === "project") {
    return state.projects.map((project) => ({ value: project.id, label: project.title || "Proyecto" }));
  }
  if (type === "finance") {
    return [
      ...state.services.map((service) => ({ value: `service:${service.id}`, label: `Gasto: ${service.name}` })),
      ...state.budgets.map((budget) => ({ value: `budget:${budget.id}`, label: `Presupuesto: ${budget.title || budget.category}` })),
      ...state.savingsGoals.map((goal) => ({ value: `goal:${goal.id}`, label: `Meta: ${goal.name}` }))
    ];
  }
  if (type === "inventory") {
    return state.inventory.map((item) => ({ value: item.id, label: item.name || "Producto" }));
  }
  if (type === "pet") {
    return state.pets.map((pet) => ({ value: pet.id, label: pet.name || "Mascota" }));
  }
  if (type === "plant") {
    return state.plants.map((plant) => ({ value: plant.id, label: plant.name || "Planta" }));
  }
  if (type === "profile") {
    return state.users.map((user) => ({ value: user.id, label: user.name || "Perfil" }));
  }
  return [];
}

function getNoteLinkedEntityLabel(type, id) {
  const option = getNoteLinkedEntityOptions(type).find((item) => item.value === id);
  return option ? option.label : "";
}

function syncNoteLinkedEntityOptions(selectedValue = null) {
  const typeSelect = qs("#note-linked-entity-type");
  const entitySelect = qs("#note-linked-entity");
  if (!typeSelect || !entitySelect) return;
  const type = typeSelect.value || "";
  const current = selectedValue !== null ? selectedValue : entitySelect.value;
  const options = getNoteLinkedEntityOptions(type);
  updateSelect("#note-linked-entity", options, type ? "Selecciona elemento" : "Sin vínculo");
  if (options.some((option) => option.value === current)) {
    entitySelect.value = current;
  }
}

function updateSelect(selector, options, placeholder) {
  const select = qs(selector);
  if (!select) return;
  const currentValue = select.value;
  let html = "";
  if (placeholder) {
    html += `<option value="">${placeholder}</option>`;
  }
  html += options
    .map((option) => `<option value="${option.value}">${escapeHTML(option.label)}</option>`)
    .join("");
  setSafeHTML(select, html);
  if (options.some((option) => option.value === currentValue)) {
    select.value = currentValue;
  }
}

function updateMultiSelect(selector, options) {
  const select = qs(selector);
  if (!select) return;
  const currentValues = Array.from(select.selectedOptions || []).map((opt) => opt.value);
  setSafeHTML(select, options
    .map((option) => `<option value="${option.value}">${escapeHTML(option.label)}</option>`)
    .join(""));
  Array.from(select.options).forEach((option) => {
    option.selected = currentValues.includes(option.value);
  });
}

function setMultiSelectValues(selector, values) {
  const select = qs(selector);
  if (!select) return;
  const selected = new Set(Array.isArray(values) ? values : []);
  Array.from(select.options || []).forEach((option) => {
    option.selected = selected.has(option.value);
  });
}

function setHidden(selector, hidden) {
  const element = qs(selector);
  if (element) {
    element.classList.toggle("hidden", hidden);
  }
}

function syncPermissionUI() {
  const financeView = canPerform("finance.view");
  [
    "#service-form",
    "#abono-form",
    "#budget-form",
    "#expense-form",
    "#income-form",
    "#savings-form",
    "#savings-contribute-form",
    "#shared-expense-form"
  ].forEach((selector) => setHidden(selector, !financeView));

  setHidden("#task-open-create-btn", !canPerform("tasks.create"));
  setHidden("#task-form", !canPerform("tasks.create"));
  setHidden("#project-form", !canPerform("tasks.create"));
  setHidden("#responsibility-template-form", !canPerform("tasks.create"));
  if (!canPerform("tasks.create")) {
    setHidden("#task-create-panel", true);
  }
  setHidden("#inventory-form", !canPerform("inventory.edit"));
  setHidden("#shopping-form", !canPerform("inventory.edit"));
  setHidden("#note-form", !canPerform("notes.edit"));
  setHidden("#responsibility-form", !canPerform("general.manageRoommates"));
  setHidden("#roommate-form", !canPerform("general.manageRoommates"));
  setHidden("#roommate-permissions-panel", !isOwnerSession());
  setHidden("#roommate-management-nav", false);
  setHidden("#roommates-management-title", false);
  setHidden(".roommate-view[data-roommate-view='profiles']", false);
  setHidden(".roommate-view[data-roommate-view='responsibilities']", false);
  setHidden("#export-encrypted-btn", !canPerform("data.importExport"));
}

function syncActionButtonsState() {
  const map = [
    { actions: ["edit-roommate", "delete-roommate", "save-permissions"], permission: "general.manageRoommates" },
    { actions: ["edit-inventory", "delete-inventory", "to-shopping", "delete-shopping"], permission: "inventory.edit" },
    { actions: ["edit-project", "complete-project", "delete-project", "edit-responsibility-template", "generate-responsibility-template", "delete-responsibility-template"], permission: "tasks.edit" },
    { actions: ["edit-note", "delete-note", "toggle-pin-note"], permission: "notes.edit" },
    { actions: ["edit-service", "delete-service", "delete-expense", "edit-shared-expense", "delete-shared-expense", "delete-abono", "delete-budget", "renew-budget-zero", "renew-budget-leftover", "move-budget-leftover-goal", "move-budget-leftover-budget", "archive-budget"], permission: "finance.addExpense" }
  ];
  map.forEach((entry) => {
    const allowed = canPerform(entry.permission);
    entry.actions.forEach((action) => {
      qsa(`[data-action="${action}"]`).forEach((button) => {
        if (button instanceof HTMLButtonElement) {
          button.disabled = !allowed;
        }
      });
    });
  });
  const notesLink = qs("#dashboard-notes-link");
  if (notesLink) notesLink.disabled = !canPerform("notes.view");
}

function syncRoommateFocus() {
  const selects = [qs("#roommate-focus")];
  const validIds = getVisibleProfilesForSession().map((user) => user.id);
  if (!activeRoommateId || !validIds.includes(activeRoommateId)) {
    activeRoommateId = validIds[0] || "";
  }
  selects.forEach((select) => {
    if (select) select.value = activeRoommateId;
  });
}

function syncActiveProfileFocus() {
  const validIds = state.users.map((user) => user.id);
  if (securityState.unlocked && securityState.currentUser && validIds.includes(securityState.currentUser.userId)) {
    activeProfileId = securityState.currentUser.userId;
    state.activeProfileId = activeProfileId;
  }
  if (!activeProfileId || !validIds.includes(activeProfileId)) {
    activeProfileId = getActiveProfileId();
    persistActiveProfile();
  }
  renderHeaderPills();
}

function renderHeaderPills() {
  const homePill = qs("#active-homie-pill");
  const profilePill = qs("#active-profile-pill");
  const homeName = securityState.envelope?.meta?.homeName || state.household?.name || "-";
  const activeProfile = getActiveProfile();
  const activeName = activeProfile?.name || securityState.currentUser?.displayName || "-";
  if (homePill) {
    homePill.textContent = `🏠 ${homeName}`;
  }
  if (profilePill) {
    profilePill.textContent = `👤 ${activeName}`;
  }
}

function syncDataSourceUI() {
  const select = qs("#data-source");
  const cloudPanel = qs("#cloud-stub");
  if (!select || !cloudPanel) return;
  const type = state.dataSource && state.dataSource.type ? state.dataSource.type : "local";
  select.value = type;
  cloudPanel.classList.toggle("hidden", type !== "cloud");
}

function syncSettingsUI() {
  const currencySelect = qs("#settings-currency");
  if (currencySelect) {
    currencySelect.value = state.household?.currency || "CRC";
  }
}

function renderDashboard() {
  qs("#summary-roommates").textContent = state.users.length;
  const today = todayISO();
  qs("#summary-tasks").textContent = state.tasks.filter(
    (task) => getTaskDueDate(task) === today && !isTaskDone(task)
  ).length;
  qs("#summary-inventory").textContent = state.inventory.length;
  qs("#summary-living").textContent = state.plants.length + state.pets.length;
  renderNotifications();
  renderDashboardHighlights();
  renderDashboardNotesPreview();
}

function renderDashboardNotesPreview() {
  const container = qs("#dashboard-notes-preview");
  if (!container) return;
  if (!canPerform("notes.view")) {
    setSafeHTML(container, '<div class="muted">Sin permiso para ver notas.</div>');
    return;
  }
  const visibleNotes = Array.isArray(state.notes) ? state.notes.filter(canViewNote) : [];
  if (visibleNotes.length === 0) {
    setSafeHTML(container, '<div class="muted">No hay notas para mostrar.</div>');
    return;
  }
  const sorted = visibleNotes
    .slice()
    .sort((a, b) => {
      const pinA = a.pinned ? 1 : 0;
      const pinB = b.pinned ? 1 : 0;
      if (pinA !== pinB) return pinB - pinA;
      const scoreA = (a.updatedAt || a.createdAt || "").toString();
      const scoreB = (b.updatedAt || b.createdAt || "").toString();
      return scoreB.localeCompare(scoreA);
    })
    .slice(0, 5);
  setSafeHTML(container, sorted
    .map((note) => {
      const snippet = String(note.content || "").slice(0, 80);
      return `
        <div class="list-row">
          <div class="row-meta">
            <strong>${note.pinned ? "📌 " : ""}${escapeHTML(note.title)}</strong>
            <span class="muted">${snippet || "Sin contenido"}${String(note.content || "").length > 80 ? "..." : ""}</span>
          </div>
        </div>
      `;
    })
    .join(""));
}

function renderNotifications() {
  const container = qs("#dashboard-notifications");
  if (!container) return;
  const today = todayISO();
  const todayVal = dateValue(today);
  const in3 = addDays(today, 3);
  const in7 = addDays(today, 7);

  const overdue = state.tasks.filter(
    (task) => isTaskOpen(task) && getTaskDueDate(task) && dateValue(getTaskDueDate(task)) < todayVal
  );
  const todayTasks = state.tasks.filter(
    (task) => isTaskOpen(task) && getTaskDueDate(task) === today
  );
  const upcoming3 = state.tasks.filter(
    (task) =>
      isTaskOpen(task) &&
      getTaskDueDate(task) &&
      dateValue(getTaskDueDate(task)) > todayVal &&
      dateValue(getTaskDueDate(task)) <= dateValue(in3)
  );
  const upcoming7 = state.tasks.filter(
    (task) =>
      isTaskOpen(task) &&
      getTaskDueDate(task) &&
      dateValue(getTaskDueDate(task)) > dateValue(in3) &&
      dateValue(getTaskDueDate(task)) <= dateValue(in7)
  );
  const upcomingFinance = state.tasks.filter(
    (task) =>
      task.taskType === "finance" &&
      isTaskOpen(task) &&
      getTaskDueDate(task) &&
      dateValue(getTaskDueDate(task)) <= dateValue(in7) &&
      dateValue(getTaskDueDate(task)) >= todayVal
  );

  const missingContrib = getMissingSharedExpenseContributions(monthKeyFromDate(today));
  const lowInventory = state.inventory.filter((item) => {
    const min = Number(item.minQuantity || 0);
    return min > 0 && Number(item.quantity || 0) <= min;
  });
  const livingCare = state.tasks.filter(
    (task) =>
      isTaskOpen(task) &&
      ["plants", "pets"].includes(task.source?.domain || "") &&
      getTaskDueDate(task) &&
      dateValue(getTaskDueDate(task)) <= dateValue(in3)
  );

  const completedToday = state.tasks.filter(
    (task) => isTaskDone(task) && task.updatedAt && task.updatedAt.slice(0, 10) === today
  ).length;
  const items = [
    { emoji: "⏰", label: "Atrasadas", count: overdue.length },
    { emoji: "📅", label: "Para hoy", count: todayTasks.length },
    { emoji: "🔜", label: "Próximas", count: upcoming3.length + upcoming7.length },
    { emoji: "💳", label: "Abonos próximos", count: upcomingFinance.length },
    { emoji: "⚠️", label: "Aportes faltantes", count: missingContrib.length },
    { emoji: "📦", label: "Stock bajo", count: lowInventory.length },
    { emoji: "🪴", label: "Cuidados", count: livingCare.length },
    { emoji: "✅", label: "Completadas", count: completedToday }
  ];

  setSafeHTML(container, items
    .map(
      (item) => `
        <div class="notification-item square">
          <span class="muted-small">${item.emoji}</span>
          <strong>${item.count}</strong>
          <span class="muted-small">${escapeHTML(item.label)}</span>
        </div>
      `
    )
    .join(""));
}

function renderDashboardHighlights() {
  const container = qs("#dashboard-next-previews");
  if (!container) return;
  const pendingTasks = state.tasks
    .filter((task) => isTaskOpen(task) && getTaskDueDate(task))
    .sort((a, b) => getTaskDueDate(a).localeCompare(getTaskDueDate(b)));
  const nextTask = pendingTasks[0] || null;
  const nextFinanceTask = pendingTasks.find((task) => task.taskType === "finance") || null;
  const activeProjects = state.projects
    .filter((project) => project.status !== "done" && project.status !== "skipped")
    .sort((a, b) => (b.progress || 0) - (a.progress || 0));
  const topProject = activeProjects[0] || null;
  const topProjectProgress = topProject ? getProjectProgress(topProject) : null;

  const nextTaskResponsible = nextTask
    ? (state.users.find((user) => user.id === nextTask.assignedToRoommateId)?.name || "Sin asignar")
    : "-";
  const nextPaymentName = nextFinanceTask
    ? getCalendarTaskLabel(nextFinanceTask, true).replace(/^Servicio:\s*/, "")
    : "-";
  const financeService = nextFinanceTask && nextFinanceTask.source?.id
    ? state.services.find((service) => service.id === nextFinanceTask.source.id)
    : null;
  const paymentAmount = financeService
    ? formatAmount(getServiceAmountForMonth(financeService, monthKeyFromDate(getTaskDueDate(nextFinanceTask) || todayISO())) || Number(financeService.estimatedAmount || 0))
    : "-";

  setSafeHTML(container, `
    <div class="notification-preview-card">
      <h4>📝 Próxima tarea a realizar</h4>
      <p><strong>${nextTask ? nextTask.title : "Sin tareas pendientes"}</strong></p>
      <p class="muted">Fecha: ${nextTask ? getTaskDueDate(nextTask) || "-" : "-"} · Responsable: ${nextTaskResponsible}</p>
    </div>
    <div class="notification-preview-card">
      <h4>💰 Próximo pago / gasto</h4>
      <p><strong>${nextPaymentName}</strong></p>
      <p class="muted">Fecha: ${nextFinanceTask ? getTaskDueDate(nextFinanceTask) || "-" : "-"} · Monto: ${paymentAmount}</p>
    </div>
    <div class="notification-preview-card">
      <h4>📁 Proyecto activo</h4>
      <p><strong>${topProject ? topProject.title : "Sin proyectos activos"}</strong></p>
      <p class="muted">${topProjectProgress ? `${topProjectProgress.completed}/${topProjectProgress.total} subtareas · ${topProjectProgress.percent}%` : "Crea un proyecto para agrupar tareas."}</p>
    </div>
  `);
}

function getRoleDisplayMeta(roleValue) {
  const role = normalizeRole(roleValue);
  const map = {
    Owner: { emoji: "👑", label: "Owner" },
    Roommate: { emoji: "🧑‍🤝‍🧑", label: "Roommate" },
    Guest: { emoji: "👥", label: "Guest" },
    Family: { emoji: "👨‍👩‍👧", label: "Family" },
    Partner: { emoji: "💞", label: "Partner" },
    Child: { emoji: "🧒", label: "Child/Teen" },
    Cleaner: { emoji: "🧹", label: "Cleaner/Helper" },
    Helper: { emoji: "🧹", label: "Cleaner/Helper" }
  };
  return map[role] || { emoji: "✍️", label: role || "Personalizado" };
}

function getVisibleProfilesForSession() {
  if (!securityState.unlocked || !securityState.currentUser) {
    return state.users;
  }
  if (isOwnerSession() || canPerform("general.manageRoommates")) {
    return state.users;
  }
  return state.users.filter((user) => user.id === securityState.currentUser.userId);
}

function canManageProfileActions(targetUser) {
  if (!targetUser || !securityState.unlocked || !securityState.currentUser) return false;
  if (isOwnerSession()) return true;
  if (canPerform("general.manageRoommates")) return true;
  return false;
}

function renderRoommates() {
  const list = qs("#roommate-list");
  if (!list) return;
  const visibleUsers = getVisibleProfilesForSession();
  if (visibleUsers.length === 0) {
    setSafeHTML(list, '<div class="muted">No hay perfiles visibles para este usuario.</div>');
    return;
  }

  setSafeHTML(list, visibleUsers
    .map((user) => {
      const roleMeta = getRoleDisplayMeta(user.role);
      const canManage = canManageProfileActions(user);
      const isCurrent = securityState.currentUser && securityState.currentUser.userId === user.id;
      const editBtn = canManage
        ? `<button class="btn btn-ghost btn-sm" data-action="edit-roommate" data-id="${escapeHTML(user.id)}">Editar</button>`
        : "";
      const deleteBtn = canManage
        ? `<button class="btn btn-danger btn-sm" data-action="delete-roommate" data-id="${escapeHTML(user.id)}">Eliminar</button>`
        : "";
      return `
        <article class="list-row profile-card">
          <div class="row-meta">
            <strong>${escapeHTML(user.name)}</strong>
            <span class="muted">${roleMeta.emoji} ${escapeHTML(roleMeta.label)}${isCurrent ? " · Perfil activo" : ""}</span>
          </div>
          <div class="row-actions">
            ${editBtn}
            ${deleteBtn}
          </div>
        </article>
      `;
    })
    .join(""));
}

function renderRolePermissions() {
  const container = qs("#role-permissions");
  if (!container) return;
  const roommate = getActiveRoommate();
  if (!roommate) {
    setSafeHTML(container, '<div class="muted">Selecciona un roommate para ver permisos.</div>');
    return;
  }

  const permissions = mergePermissions(roommate.role, roommate.permissions);
  const entries = getPermissionChecklist(permissions);
  const canManage = canPerform("general.manageRoommates");
  setSafeHTML(container, `
    <div class="permission-grid">
      ${entries
        .map(
          (entry) => `
          <label class="permission-item">
            <span>${escapeHTML(entry.label)}<span class="muted-small"> · ${escapeHTML(entry.description)}</span></span>
            <input type="checkbox" data-permission="${entry.key}" ${entry.checked ? "checked" : ""} ${canManage ? "" : "disabled"} />
          </label>
        `
        )
        .join("")}
    </div>
    <div class="top-actions">
      <button class="btn btn-ghost btn-sm" type="button" data-action="save-permissions" ${canManage ? "" : "disabled"}>Guardar permisos</button>
    </div>
  `);
}

function renderResponsibilities() {
  const servicesContainer = qs("#responsibility-services");
  const tasksContainer = qs("#responsibility-tasks");
  const notesInput = qs("#responsibility-notes");
  if (!servicesContainer || !tasksContainer || !notesInput) return;

  const roommate = getActiveRoommate();
  if (!roommate) {
    setSafeHTML(servicesContainer, '<div class="muted">Crea un roommate para asignar servicios.</div>');
    setSafeHTML(tasksContainer, '<div class="muted">Crea un roommate para asignar tareas.</div>');
    notesInput.value = "";
    return;
  }

  const selectedServices = Array.isArray(roommate.financialResponsibilities)
    ? roommate.financialResponsibilities
    : [];
  const selectedTasks = Array.isArray(roommate.operationalResponsibilities)
    ? roommate.operationalResponsibilities
    : [];

  if (state.services.length === 0) {
    setSafeHTML(servicesContainer, '<div class="muted">No hay servicios creados aun.</div>');
  } else {
    setSafeHTML(servicesContainer, state.services
      .map(
        (service) => `
          <label class="check-item">
            <input type="checkbox" value="${escapeHTML(service.id)}" ${selectedServices.includes(service.id) ? "checked" : ""} />
            <span>${escapeHTML(service.name)}</span>
          </label>
        `
      )
      .join(""));
  }

  if (state.taskTemplates.length === 0) {
    setSafeHTML(tasksContainer, '<div class="muted">No hay tareas creadas aun.</div>');
  } else {
    setSafeHTML(tasksContainer, state.taskTemplates
      .map(
        (task) => `
          <label class="check-item">
            <input type="checkbox" value="${escapeHTML(task.id)}" ${selectedTasks.includes(task.id) ? "checked" : ""} />
            <span>${escapeHTML(task.title)}</span>
          </label>
        `
      )
      .join(""));
  }

  notesInput.value = roommate.responsibilityNotes || "";
}

function renderRoommateTasks() {
  const list = qs("#roommate-task-list");
  if (!list) return;
  if (!canPerform("tasks.view")) {
    setSafeHTML(list, '<div class="muted">No tienes permiso para ver tareas.</div>');
    return;
  }
  const roommate = getActiveRoommate();
  if (!roommate) {
    setSafeHTML(list, '<div class="muted">Crea un roommate para ver sus tareas.</div>');
    return;
  }

  const tasks = getTasksForRoommate(roommate).slice().sort((a, b) => {
    const dueA = getTaskDueDate(a);
    const dueB = getTaskDueDate(b);
    if (!dueA && !dueB) return 0;
    if (!dueA) return 1;
    if (!dueB) return -1;
    return dueA.localeCompare(dueB);
  });

  if (tasks.length === 0) {
    setSafeHTML(list, '<div class="muted">No hay tareas para este roommate.</div>');
    return;
  }

  setSafeHTML(list, tasks
    .map((task) => {
      const typeLabel = task.taskType === "finance" ? "Dinero" : (task.taskType === "plantsPets" ? "Plantas/Mascotas" : "Casa");
      const statusLabel = taskStatusLabel(task.status);
      const dueLabel = getTaskDueDate(task) || "Sin fecha";
      const title = getCalendarTaskLabel(task, false);
      const actionBtn = isTaskOpen(task)
        ? `<button class="btn btn-ghost btn-sm" data-action="done-roommate-task" data-id="${escapeHTML(task.id)}">Marcar hecha</button>`
        : "";
      return `
        <div class="list-row">
          <div class="row-meta">
            <strong>${escapeHTML(title)}</strong>
            <span class="muted">Tipo: ${escapeHTML(typeLabel)} | Fecha: ${escapeHTML(dueLabel)} | Estado: ${statusLabel}</span>
          </div>
          <div class="row-actions">
            ${actionBtn}
          </div>
        </div>
      `;
    })
    .join(""));
}

function buildCalendarEvents(currentState) {
  const usersMap = new Map((currentState.users || []).map((user) => [user.id, user.name]));
  const events = [];
  const pushEvent = (event) => {
    if (!event || !event.date) return;
    events.push(event);
  };

  const range = getCalendarRangeBounds();
  activeTaskRecordsV2(currentState.tasks || []).forEach((task) => {
    const normalizedTask = normalizeTask(task);
    const instances = expandRecurrence(normalizedTask, range.start, range.end);
    if (instances.length === 0) return;
    const assignees = getTaskAssignees(task);
    const ownerNames = assignees.length > 0
      ? assignees.map((id) => usersMap.get(id) || "Sin asignar").join(", ")
      : "Sin asignar";
    instances.forEach((instance) => {
      const viewTask = taskForOccurrenceV2(task, instance.date);
      pushEvent({
        id: task.id,
        instanceStart: instance.start,
        instanceEnd: instance.end,
        date: instance.date,
        time: viewTask.allDay ? null : isoToTime(viewTask.start),
        allDay: Boolean(viewTask.allDay),
        title: viewTask.title || "Tarea",
        notes: viewTask.notes || viewTask.description || "",
        status: occurrenceStatusV2(task, instance.date),
        category: task.category || "operational",
        type: task.taskType || (task.category === "derived" ? "derived" : "operational"),
        source: task.source?.domain || task.source?.kind || "task",
        owner: ownerNames,
        profile: assignees[0] || "",
        assignees,
        origin: task.origin || "custom",
        categoryId: task.categoryId || null,
        categoryIcon: task.categoryIcon || null
      });
    });
  });

  const dedup = new Map();
  events.forEach((event) => {
    const key = [event.id || "", event.instanceStart || event.date, event.title, event.type, event.source, event.profile].join("|");
    if (!dedup.has(key)) {
      dedup.set(key, event);
    }
  });
  return Array.from(dedup.values()).sort((a, b) => {
    if (a.date === b.date) {
      const timeA = a.time || "99:99";
      const timeB = b.time || "99:99";
      if (timeA === timeB) return a.title.localeCompare(b.title);
      return timeA.localeCompare(timeB);
    }
    return a.date.localeCompare(b.date);
  });
}

function filterCalendarEventsForSession(events) {
  return events.filter(event => {
    const task = state.tasks.find(item => item.id === event.id);
    return task && canViewTaskV2(task);
  });
}

function getCalendarRangeBounds() {
  const start = `${calendarState.year}-${pad2(calendarState.month + 1)}-01`;
  const end = `${calendarState.year}-${pad2(calendarState.month + 1)}-${pad2(new Date(calendarState.year, calendarState.month + 1, 0).getDate())}`;
  return { start, end };
}

function shiftCalendarRange(direction) {
  if (calendarState.panel === "day") { setAgendaDate(addDays(agendaState.selectedDate || todayISO(), direction)); return; }
  calendarState.month += direction;
  if (calendarState.month < 0) {
    calendarState.month = 11;
    calendarState.year -= 1;
  }
  if (calendarState.month > 11) {
    calendarState.month = 0;
    calendarState.year += 1;
  }
  calendarState.focusDate = `${calendarState.year}-${pad2(calendarState.month + 1)}-01`;
}

function renderAgendaDay() {
  const list = qs("#agenda-task-list");
  const input = qs("#agenda-date");
  if (!list || !input) return;
  const date = input.value || agendaState.selectedDate || todayISO();
  agendaState.selectedDate = date;
  input.value = date;

  const events = filterCalendarEventsForSession(buildCalendarEvents(state))
    .filter((event) => event.date === date);

  if (events.length === 0) {
    setSafeHTML(list, `
      <div class="list-row">
        <div class="row-meta">
          <strong>Sin tareas para este día</strong>
          <span class="muted">Puedes crear una tarea operacional para esta fecha.</span>
        </div>
        <div class="row-actions">
          <button class="btn btn-ghost btn-sm" data-action="new-task-on-date" data-date="${date}">Nueva tarea</button>
        </div>
      </div>
    `);
    return;
  }

  setSafeHTML(list, events
    .map((event) => renderCalendarEventRow(event, "done-agenda-task"))
    .join(""));
}

function getCalendarEventIcon(event) {
  const source = event.source || event.origin || "";
  if (event.status === "done") return "✅";
  if (source === "finance" || event.type === "finance") return "💰";
  if (source === "inventory") return "🛒";
  if (source === "plants") return "🪴";
  if (source === "pets") return "🐾";
  if (event.category === "derived") return "↻";
  return event.categoryIcon || "•";
}

function renderCalendarEventRow(event, doneAction = "") {
  const doneButton = doneAction && event.status !== "done"
    ? `<button class="btn btn-ghost btn-sm" data-action="${doneAction}" data-id="${escapeHTML(event.id)}">Completar</button>`
    : "";
  return `
    <div class="calendar-event-row">
      <div class="calendar-event-icon" aria-hidden="true">${getCalendarEventIcon(event)}</div>
      <div class="row-meta">
        <strong>${event.time ? `${event.time} · ` : ""}${getEventDisplayTitle(event)}</strong>
        <span class="muted">${taskStatusLabel(event.status)} · ${event.category === "derived" ? "Automática" : "Manual"}${event.owner ? ` · ${event.owner}` : ""}</span>
      </div>
      <div class="row-actions">
        <button class="btn btn-ghost btn-sm" data-action="open-task-detail" data-id="${escapeHTML(event.id)}">Ver</button>
        ${doneButton}
      </div>
    </div>
  `;
}

function renderCalendar() {
  const grid = qs("#calendar-grid");
  const monthLabel = qs("#calendar-month-label");
  const monthView = qs("#calendar-month-view");
  if (!grid || !monthLabel || !monthView) return;
  if (!canPerform("tasks.view") && !canPerform("finance.view") && !canPerform("inventory.view")) {
    setSafeHTML(grid, '<div class="muted">No tienes permiso para ver el calendario.</div>');
    return;
  }

  setCalendarPanel(calendarState.panel || "calendar");
  ensureTemplateTasksForMonth(calendarState.year, calendarState.month);
  if (agendaState.selectedDate) {
    ensureTemplateTasksForDate(agendaState.selectedDate);
  }
  ensureFinanceTasks();

  const events = filterCalendarEventsForSession(buildCalendarEvents(state));

  monthLabel.textContent = calendarState.panel === "day" ? friendlyDateV2(agendaState.selectedDate) : getMonthLabel(calendarState.year, calendarState.month);

  const year = calendarState.year;
  const month = calendarState.month;
  const firstDay = new Date(year, month, 1).getDay();
  const offset = (firstDay + 6) % 7;
  const daysInMonth = new Date(year, month + 1, 0).getDate();
  const today = todayISO();
  let gridHtml = "";
  for (let i = 0; i < offset; i += 1) {
    gridHtml += '<div class="calendar-cell empty"></div>';
  }
  for (let day = 1; day <= daysInMonth; day += 1) {
    const date = `${year}-${pad2(month + 1)}-${pad2(day)}`;
    const dayEvents = events.filter((event) => event.date === date);
    const countButton = dayEvents.length > 0
      ? `<button type="button" class="calendar-count-btn" data-action="view-day" data-date="${date}" aria-label="Ver ${dayEvents.length} tareas del ${date}">${dayEvents.length}</button>`
      : '<span class="calendar-count-placeholder" aria-hidden="true"></span>';
    const todayClass = date === today ? "today" : "";
    const selectedClass = date === agendaState.selectedDate ? "selected" : "";
    gridHtml += `
      <div class="calendar-cell ${todayClass} ${selectedClass}" data-date="${date}">
        <div class="calendar-day-row">
          <span class="calendar-day">${day}</span>
          <button type="button" class="calendar-icon-btn" data-action="new-task-on-date" data-date="${date}" aria-label="Crear tarea el ${date}">+</button>
        </div>
        <div class="calendar-cell-actions" aria-label="${dayEvents.length} tareas">
          ${countButton}
        </div>
      </div>
    `;
  }
  const totalCells = offset + daysInMonth;
  const remaining = (7 - (totalCells % 7)) % 7;
  for (let i = 0; i < remaining; i += 1) {
    gridHtml += '<div class="calendar-cell empty"></div>';
  }
  setSafeHTML(grid, gridHtml);
}

function getMonthlyOccurrenceCountInRange(dueDay, start, end) {
  let count = 0;
  const startDate = new Date(`${start}T00:00:00`);
  const endDate = new Date(`${end}T00:00:00`);
  let cursor = new Date(startDate.getFullYear(), startDate.getMonth(), 1);
  while (cursor <= endDate) {
    const daysInMonth = new Date(cursor.getFullYear(), cursor.getMonth() + 1, 0).getDate();
    const day = Math.max(1, Math.min(Number(dueDay) || 1, daysInMonth));
    const occurrence = `${cursor.getFullYear()}-${pad2(cursor.getMonth() + 1)}-${pad2(day)}`;
    if (isDateBetween(occurrence, start, end)) {
      count += 1;
    }
    cursor = new Date(cursor.getFullYear(), cursor.getMonth() + 1, 1);
  }
  return count;
}

function getFinancePlannedTotals(start, end, scope, personId) {
  const days = Math.max(1, Math.floor((dateValue(end) - dateValue(start)) / 86400000) + 1);
  let servicesPlanned = 0;
  let sharedPlanned = 0;
  let budgetPlanned = 0;

  state.services.forEach((service) => {
    const amount = getServiceAmountForMonth(service, financeState.anchorDate.slice(0, 7)) || Number(service.estimatedAmount) || 0;
    if (amount <= 0) return;
    const recurrence = service.recurrence || "monthly";
    if (recurrence === "weekly") {
      servicesPlanned += amount * Math.ceil(days / 7);
      return;
    }
    if (recurrence === "biweekly") {
      servicesPlanned += amount * Math.ceil(days / 14);
      return;
    }
    const count = getMonthlyOccurrenceCountInRange(service.dueDay || 1, start, end);
    servicesPlanned += amount * count;
  });

  state.sharedExpenses.forEach((expense) => {
    const total = Number(expense.totalAmount) || 0;
    if (total <= 0) return;
    const parts = getSharedExpenseScheduleParts(expense, Number(start.slice(0, 4)), Number(start.slice(5, 7)) - 1);
    if (parts.some((part) => isDateBetween(part.dueDate, start, end))) {
      sharedPlanned += total;
      return;
    }
    if (start.slice(0, 7) !== end.slice(0, 7)) {
      const inEndMonth = getSharedExpenseScheduleParts(expense, Number(end.slice(0, 4)), Number(end.slice(5, 7)) - 1);
      if (inEndMonth.some((part) => isDateBetween(part.dueDate, start, end))) {
        sharedPlanned += total;
      }
    }
  });

  const monthKey = financeState.anchorDate.slice(0, 7);
  const monthDays = new Date(Number(monthKey.slice(0, 4)), Number(monthKey.slice(5, 7)), 0).getDate();
  state.budgets
    .filter((budget) => isBudgetActiveInMonth(budget, monthKey) && matchesScopeAndPerson(budget, scope, personId))
    .forEach((budget) => {
      const amount = Number(budget.amount) || 0;
      if (days >= monthDays) {
        budgetPlanned += amount;
      } else {
        budgetPlanned += amount * (days / monthDays);
      }
    });

  if (scope === "household") {
    return { servicesPlanned, sharedPlanned, budgetPlanned };
  }
  if (scope === "personal") {
    return { servicesPlanned: 0, sharedPlanned: 0, budgetPlanned };
  }
  return { servicesPlanned, sharedPlanned, budgetPlanned };
}

function renderFinanceDashboard() {
  const kpis = qs("#finance-kpis");
  const miniKpis = qs("#finance-mini-kpis");
  const alerts = qs("#finance-alerts");
  const periodInput = qs("#finance-period");
  const anchorInput = qs("#finance-anchor-date");
  const scopeInput = qs("#finance-scope");
  const personInput = qs("#finance-person");
  if (!kpis || !alerts) return;

  if (periodInput) periodInput.value = financeState.period || "month";
  if (anchorInput) anchorInput.value = financeState.anchorDate || todayISO();
  if (scopeInput) scopeInput.value = financeState.scope || "all";
  if (personInput) {
    personInput.value = financeState.personId || "";
    personInput.disabled = financeState.scope !== "personal";
  }

  const { start, end } = getPeriodRange(financeState.period, financeState.anchorDate);
  const scope = financeState.scope || "all";
  const personId = financeState.personId || "";

  const entries = getEntries().filter(
    (item) => isDateBetween(item.date, start, end) && matchesScopeAndPerson(item, scope, personId)
  );
  const expenses = state.expenses.filter(
    (item) => isDateBetween(item.date, start, end) && matchesScopeAndPerson(item, scope, personId)
  );
  const totalIncome = entries.reduce((sum, item) => sum + Number(item.amount || 0), 0);
  const totalExpense = expenses.reduce((sum, item) => sum + Number(item.amount || 0), 0);
  const planned = getFinancePlannedTotals(start, end, scope, personId);
  const plannedTotal = planned.servicesPlanned + planned.sharedPlanned + planned.budgetPlanned;
  const projectedBalance = totalIncome - Math.max(totalExpense, plannedTotal);

  const cards = [
    { label: "Ganancias reportadas", value: formatAmount(totalIncome) },
    { label: "Gastos reportados", value: formatAmount(totalExpense) },
    { label: "Gastos previstos", value: formatAmount(plannedTotal) },
    { label: "Balance proyectado", value: formatAmount(projectedBalance) }
  ];
  setSafeHTML(kpis, cards
    .map(
      (item) => `
        <div class="summary-card">
          <h3>${escapeHTML(item.label)}</h3>
          <p>${item.value}</p>
        </div>
      `
    )
    .join(""));

  if (miniKpis) {
    const compact = [
      { label: "Servicios", value: state.services.length },
      { label: "Abonos", value: getAbonos().length },
      { label: "Presupuestos", value: state.budgets.length },
      { label: "Gastos", value: state.expenses.length },
      { label: "Ganancias", value: getEntries().length },
      { label: "Metas", value: state.savingsGoals.length }
    ];
    setSafeHTML(miniKpis, compact
      .map((item) => `
        <div class="summary-card">
          <h3>${escapeHTML(item.label)}</h3>
          <p>${item.value}</p>
        </div>
      `)
      .join(""));
  }

  const monthKey = financeState.anchorDate.slice(0, 7);
  const monthExpenses = state.expenses.filter(
    (item) => monthKeyFromDate(item.date) === monthKey && matchesScopeAndPerson(item, scope, personId)
  );
  const budgetAlerts = state.budgets
    .filter((budget) => isBudgetActiveInMonth(budget, monthKey) && matchesScopeAndPerson(budget, scope, personId))
    .map((budget) => {
      const spent = getBudgetMetrics(budget).spent;
      const assigned = Number(budget.amount || 0);
      const ratio = assigned > 0 ? spent / assigned : 0;
      if (ratio >= 1) {
        return `Presupuesto agotado en ${escapeHTML(budget.category)}: ${formatAmount(spent)} de ${formatAmount(assigned)}.`;
      }
      if (ratio >= 0.9) {
        return `Alerta: ${escapeHTML(budget.category)} llega al ${(ratio * 100).toFixed(0)}% del presupuesto.`;
      }
      return "";
    })
    .filter(Boolean);

  const extra = [];
  if (scope !== "personal" && planned.servicesPlanned + planned.sharedPlanned > 0) {
    extra.push(`Previsto en gastos recurrentes: ${formatAmount(planned.servicesPlanned + planned.sharedPlanned)}.`);
  }
  if (planned.budgetPlanned > 0) {
    extra.push(`Previsto en presupuestos: ${formatAmount(planned.budgetPlanned)}.`);
  }
  const allAlerts = [...budgetAlerts, ...extra];
  setSafeHTML(alerts, allAlerts.length === 0
    ? '<div class="muted">Sin alertas para este periodo.</div>'
    : allAlerts.map((text) => `<div class="notification-item"><span>${text}</span></div>`).join(""));
}

function renderServices() {
  const tbody = qs("#service-table tbody");
  renderServiceParticipantsInputs();
  if (!canPerform("finance.view")) {
    setSafeHTML(tbody, '<tr><td colspan="6" class="muted">No tienes permiso para ver finanzas.</td></tr>');
    return;
  }
  const allGastos = getUnifiedGastos();
  const filteredGastos = allGastos.filter((item) => item.isRecurrente);
  if (filteredGastos.length === 0) {
    setSafeHTML(tbody, renderEmptyTableRow(
      6,
      "Todavia no hay gastos. Crea tu primer gasto aqui.",
      "#service-form",
      "Crear gasto"
    ));
    return;
  }

  setSafeHTML(tbody, filteredGastos
    .map(
      (gasto) => {
        const monthKey = monthKeyFromDate(todayISO());
        const service = gasto.sourceKind === "servicio" ? state.services.find((item) => item.id === gasto.id) : null;
        const targetType = gasto.sourceKind === "shared" ? "gastoCompartido" : "servicio";
        const amountPeriodo = service ? getServiceAmountForMonth(service, monthKey) : Number(gasto.monto || 0);
        const totalAbonado = getAbonos()
          .filter((item) => item.targetType === targetType && item.targetId === gasto.id && monthKeyFromDate(item.fecha) === monthKey)
          .reduce((sum, item) => sum + Number(item.monto || 0), 0);
        const contributionSummary = service ? getServiceContributionSummary(service, monthKey) : [];
        const contributionLabel = contributionSummary.length > 0
          ? contributionSummary
            .map((item) => `${getUserName(item.userId)}: ${formatAmount(item.paid)} / ${formatAmount(item.expected)}${item.remaining > 0 ? ` · falta ${formatAmount(item.remaining)}` : ""}`)
            .join(" | ")
          : "";
        const baseAmount = service ? amountPeriodo : Number(gasto.monto || 0);
        const pendiente = Math.max(0, Number(baseAmount || 0) - totalAbonado);
        const percent = baseAmount ? Math.min(100, (totalAbonado / baseAmount) * 100) : 0;
        const metrics = service ? getServiceVariableMetrics(service) : { promedio: 0, maximo: 0, minimo: 0 };
        const metricsLabel = service && service.tipoMonto === "variable"
          ? `Prom: ${formatAmount(metrics.promedio)} | Max: ${formatAmount(metrics.maximo)} | Min: ${formatAmount(metrics.minimo)}`
          : "Monto fijo";
        const divisionLabel = gasto.isShared
          ? (service && service.reglaDivision === "percentage" ? "Por porcentaje" : service && service.reglaDivision === "fixed" ? "Montos fijos" : "Compartido")
          : "No compartido";
        const sourceLabel = gasto.isService ? "Servicio" : (gasto.isRecurrente ? "Recurrente" : "No recurrente");
        const scopeLabel = gasto.scope === "personal" ? "Personal" : "Hogar";
        const actionId = `${gasto.sourceKind}:${escapeHTML(gasto.id)}`;
        return `
          <tr>
            <td>
              ${gasto.nombre}
              <div class="muted-small">${escapeHTML(sourceLabel)} | ${scopeLabel} | ${getRecurrenceLabel(gasto.recurrence || "monthly")}</div>
              ${gasto.descripcion ? `<div class="muted-small">${gasto.descripcion}</div>` : ""}
              <div class="muted-small">Categoría: ${gasto.categoria || "-"}</div>
              <div class="muted-small">${service && service.tipoMonto === "variable" ? "Variable" : "Fijo"} | ${metricsLabel}</div>
              <div class="muted-small">Abonado: ${formatAmount(totalAbonado)} | Pendiente: ${formatAmount(pendiente)}</div>
              ${contributionLabel ? `<div class="muted-small">Contribuciones: ${contributionLabel}</div>` : ""}
              <div class="progress"><div class="progress-bar" style="width:${percent}%"></div></div>
            </td>
            <td>${formatAmount(baseAmount)}</td>
            <td>${gasto.dueDay || gasto.fecha || "-"}</td>
            <td>${getUserName(gasto.payerId)}</td>
            <td>${divisionLabel}</td>
            <td>
              <button class="btn btn-ghost btn-sm" data-action="edit-service" data-id="${actionId}">Editar</button>
              <button class="btn btn-danger btn-sm" data-action="delete-service" data-id="${actionId}">Eliminar</button>
            </td>
          </tr>
        `;
      }
    )
    .join(""));
}

function renderAbonos() {
  const tbody = qs("#abono-table tbody");
  if (!canPerform("finance.view")) {
    setSafeHTML(tbody, '<tr><td colspan="5" class="muted">No tienes permiso para ver finanzas.</td></tr>');
    const summary = qs("#abono-summary");
    if (summary) {
      setSafeHTML(summary, '<span class="muted">Sin acceso a finanzas.</span>');
    }
    return;
  }
  const abonos = getAbonos();
  if (abonos.length === 0) {
    setSafeHTML(tbody, renderEmptyTableRow(
      5,
      "Todavia no hay abonos. Crea tu primer abono aqui.",
      "#abono-form",
      "Registrar abono"
    ));
  } else {
    setSafeHTML(tbody, abonos
      .map(
        (abono) => `
          <tr>
            <td>${getAbonoTargetLabel(abono)}</td>
            <td>${formatAmount(abono.monto)}</td>
            <td>${getUserName(abono.roommateId)}</td>
            <td>${abono.fecha || ""}</td>
            <td>
              <button class="btn btn-danger btn-sm" data-action="delete-abono" data-id="${escapeHTML(abono.id)}">Eliminar</button>
            </td>
          </tr>
        `
      )
      .join(""));
  }

  const summary = qs("#abono-summary");
  if (abonos.length === 0) {
    setSafeHTML(summary, '<span class="muted">Sin resumen aun.</span>');
    return;
  }

  const totals = {};
  state.users.forEach((user) => {
    totals[user.id] = 0;
  });
  abonos.forEach((abono) => {
    if (totals[abono.roommateId] !== undefined) {
      totals[abono.roommateId] += Number(abono.monto) || 0;
    }
  });

  setSafeHTML(summary, `
    <strong>Totales por roommate</strong>
    <div class="list">
      ${state.users
        .map((user) => {
          const total = totals[user.id] || 0;
          return `
            <div class="list-row">
              <div class="row-meta">
                <strong>${escapeHTML(user.name)}</strong>
                <span class="muted">${formatAmount(total)}</span>
              </div>
            </div>
          `;
        })
        .join("")}
    </div>
  `);
}

function renderBudgets() {
  const list = qs("#budget-list");
  const monthInput = qs("#budget-month");
  if (monthInput) {
    if (!monthInput.value) {
      monthInput.value = financeState.budgetMonth;
    }
    financeState.budgetMonth = monthInput.value || financeState.budgetMonth;
  }
  if (!list) return;
  if (!canPerform("finance.view")) {
    setSafeHTML(list, '<div class="muted">No tienes permiso para ver finanzas.</div>');
    return;
  }

  const monthKey = financeState.budgetMonth || monthKeyFromDate(todayISO());
  const budgets = state.budgets.filter(
    (budget) => isBudgetActiveInMonth(budget, monthKey) && matchesScopeAndPerson(budget, financeState.scope, financeState.personId)
  );

  if (budgets.length === 0) {
    setSafeHTML(list, renderEmptyState(
      "Todavia no hay presupuestos. Crea tu primer presupuesto aqui.",
      "#budget-form",
      "Crear presupuesto"
    ));
    return;
  }

  setSafeHTML(list, budgets
    .map((budget) => {
      const metrics = getBudgetMetrics(budget);
      const remaining = metrics.remaining;
      const percent = metrics.progress;
      const renewalOptions = metrics.expired && remaining > 0
        ? `
          <div class="renewal-actions">
            <span class="muted-small">Presupuesto vencido. Decide qué hacer con ${formatAmount(remaining)}.</span>
            <button class="btn btn-ghost btn-sm" data-action="renew-budget-zero" data-id="${escapeHTML(budget.id)}">Renovar desde cero</button>
            <button class="btn btn-ghost btn-sm" data-action="renew-budget-leftover" data-id="${escapeHTML(budget.id)}">Sumar sobrante</button>
            <button class="btn btn-ghost btn-sm" data-action="move-budget-leftover-goal" data-id="${escapeHTML(budget.id)}">Mover a meta</button>
            <button class="btn btn-ghost btn-sm" data-action="move-budget-leftover-budget" data-id="${escapeHTML(budget.id)}">Mover a presupuesto</button>
            <button class="btn btn-danger btn-sm" data-action="archive-budget" data-id="${escapeHTML(budget.id)}">Cerrar</button>
          </div>
        `
        : "";
      const statusLabel = budget.archived ? "Archivado" : (metrics.expired ? "Vencido" : "Activo");
      return `
        <div class="list-row">
          <div class="row-meta">
            <strong>${escapeHTML(budget.title || budget.category)}</strong>
            <span class="muted">Asignado: ${formatAmount(budget.amount)} | Gastado: ${formatAmount(metrics.spent)} | Restante: ${formatAmount(remaining)}</span>
            <span class="muted-small">${escapeHTML(budget.category)} | ${budget.startDate || "-"} → ${budget.endDate || "-"} | ${statusLabel}</span>
            <span class="muted-small">${budget.scope === "personal" ? `Personal (${getUserName(budget.ownerId)})` : "Hogar"} | Renovación: ${getRecurrenceLabel(budget.renewal || "none")}</span>
            <div class="progress"><div class="progress-bar" style="width: ${percent}%"></div></div>
            ${renewalOptions}
          </div>
          <div class="row-actions">
            <button class="btn btn-danger btn-sm" data-action="delete-budget" data-id="${escapeHTML(budget.id)}">Eliminar</button>
          </div>
        </div>
      `;
    })
    .join(""));
}

function renderExpenses() {
  const list = qs("#expense-list");
  if (!list) return;
  if (!canPerform("finance.view")) {
    setSafeHTML(list, '<div class="muted">No tienes permiso para ver finanzas.</div>');
    return;
  }
  const filter = qs("#expenses-filter")?.value || "all";
  const search = normalizeNameKey(qs("#expenses-search")?.value || "");
  const filtered = getUnifiedGastos().filter((item) => {
    const haystack = normalizeNameKey(`${item.nombre || ""} ${item.categoria || ""} ${item.fecha || ""}`);
    if (search && !haystack.includes(search)) return false;
    if (filter === "services") return item.isService;
    if (filter === "non-recurrent") return !item.isRecurrente;
    if (filter === "shared") return item.isShared;
    if (filter === "non-shared") return !item.isShared;
    return true;
  });
  if (filtered.length === 0) {
    setSafeHTML(list, renderEmptyState(
      "Todavia no hay gastos. Crea tu primer gasto aqui.",
      "#service-form",
      "Registrar gasto"
    ));
    return;
  }

  const items = filtered
    .slice()
    .sort((a, b) => (b.fecha || "").localeCompare(a.fecha || ""))
    .slice(0, 10);

  setSafeHTML(list, items
    .map((expense) => `
      <div class="list-row">
        <div class="row-meta">
          <strong>${expense.nombre}</strong>
          <span class="muted">${expense.fecha || "-"} | ${formatAmount(expense.monto)} | ${expense.isShared ? "Compartido" : "No compartido"}</span>
          <span class="muted-small">${expense.isService ? "Servicio" : (expense.isRecurrente ? "Recurrente" : "No recurrente")}</span>
        </div>
        <div class="row-actions">
          ${expense.sourceKind === "servicio" ? `<button class="btn btn-ghost btn-sm" data-action="edit-service" data-id="${expense.sourceKind}:${escapeHTML(expense.id)}">Editar</button>` : ""}
          <button class="btn btn-danger btn-sm" data-action="delete-service" data-id="${expense.sourceKind}:${escapeHTML(expense.id)}">Eliminar</button>
        </div>
      </div>
    `)
    .join(""));
}

function renderIncomes() {
  const list = qs("#income-list");
  if (!list) return;
  if (!canPerform("finance.view")) {
    setSafeHTML(list, '<div class="muted">No tienes permiso para ver finanzas.</div>');
    return;
  }
  const filtered = getEntries().filter((item) => matchesScopeAndPerson(item, financeState.scope, financeState.personId));
  if (filtered.length === 0) {
    setSafeHTML(list, renderEmptyState(
      "Todavia no hay entradas. Crea tu primera entrada aqui.",
      "#income-form",
      "Registrar entrada"
    ));
    return;
  }

  const items = filtered
    .slice()
    .sort((a, b) => (b.date || "").localeCompare(a.date || ""))
    .slice(0, 10);

  setSafeHTML(list, items
    .map((income) => `
      <div class="list-row">
        <div class="row-meta">
          <strong>${income.source}</strong>
          <span class="muted">${income.date || "-"} | ${formatAmount(income.amount)}</span>
          <span class="muted-small">${income.scope === "personal" ? `Personal (${getUserName(income.ownerId)})` : "Hogar"} | ${income.showInCalendar !== false ? "Calendario: sí" : "Calendario: no"}</span>
        </div>
        <div class="row-actions">
          <button class="btn btn-danger btn-sm" data-action="delete-income" data-id="${escapeHTML(income.id)}">Eliminar</button>
        </div>
      </div>
    `)
    .join(""));
}

function renderSavings() {
  const list = qs("#savings-list");
  if (!list) return;
  if (!canPerform("finance.view")) {
    setSafeHTML(list, '<div class="muted">No tienes permiso para ver finanzas.</div>');
    return;
  }
  if (state.savingsGoals.length === 0) {
    setSafeHTML(list, renderEmptyState(
      "Todavia no hay metas. Crea tu primera meta aqui.",
      "#savings-form",
      "Crear meta"
    ));
    return;
  }

  setSafeHTML(list, state.savingsGoals
    .map((goal) => {
      const percent = goal.targetAmount ? Math.min(100, (goal.currentAmount / goal.targetAmount) * 100) : 0;
      return `
        <div class="list-row">
          <div class="row-meta">
            <strong>${escapeHTML(goal.name)}</strong>
            <span class="muted">Meta: ${formatAmount(goal.targetAmount)} | Actual: ${formatAmount(goal.currentAmount)}</span>
            <div class="progress"><div class="progress-bar" style="width: ${percent}%"></div></div>
          </div>
          <div class="row-actions">
            <button class="btn btn-danger btn-sm" data-action="delete-savings" data-id="${escapeHTML(goal.id)}">Eliminar</button>
          </div>
        </div>
      `;
    })
    .join(""));
}

function renderSharedExpenseCustomSplits(existing) {
  const container = qs("#shared-expense-custom");
  if (!container) return;
  if (!canPerform("finance.view")) {
    setSafeHTML(container, '<div class="muted">Sin acceso a finanzas.</div>');
    return;
  }
  const customSplits = existing || {};
  if (state.users.length === 0) {
    setSafeHTML(container, '<div class="muted">Agrega roommates para asignar montos.</div>');
    return;
  }
  setSafeHTML(container, state.users
    .map((user) => `
      <label class="check-item">
        <span>${escapeHTML(user.name)}</span>
        <input type="number" step="0.01" min="0" placeholder="Monto o %" data-roommate="${escapeHTML(user.id)}" value="${customSplits[user.id] || ""}" />
      </label>
    `)
    .join(""));
}

function renderSharedExpenses() {
  const list = qs("#shared-expense-list");
  if (!list) return;

  if (!canPerform("finance.view")) {
    setSafeHTML(list, '<div class="muted">No tienes permiso para ver finanzas.</div>');
    return;
  }
  syncSharedExpenseControlsUI();
  renderSharedExpenseCustomSplits(getSharedExpenseCustomSplitValues());
  const ownerSelect = qs("#shared-expense-owner");
  if (ownerSelect && !ownerSelect.value) {
    ownerSelect.value = getDefaultOwnerId();
  }

  if (state.sharedExpenses.length === 0) {
    setSafeHTML(list, renderEmptyState(
      "Todavia no hay gastos compartidos. Crea tu primer gasto compartido aqui.",
      "#shared-expense-form",
      "Crear gasto compartido"
    ));
    return;
  }

  const monthKey = monthKeyFromDate(todayISO());
  setSafeHTML(list, state.sharedExpenses
    .map((expense) => {
      const { totals, totalPaid } = getSharedExpenseContributions(expense.id, monthKey);
      const percent = expense.totalAmount ? Math.min(100, (totalPaid / expense.totalAmount) * 100) : 0;
      const shares = getSharedExpenseShares(expense);
      const missing = Object.keys(shares)
        .map((roommateId) => {
          const expected = Number(shares[roommateId] || 0);
          const paid = Number(totals[roommateId] || 0);
          const delta = expected - paid;
          if (delta <= 0.01) return "";
          return `${getUserName(roommateId)}: ${formatAmount(delta)}`;
        })
        .filter(Boolean)
        .join(" | ");

      return `
        <div class="list-row">
          <div class="row-meta">
            <strong>${escapeHTML(expense.name)}</strong>
            <span class="muted">Total: ${formatAmount(expense.totalAmount)} | Pagado: ${formatAmount(totalPaid)}</span>
            <div class="progress"><div class="progress-bar" style="width: ${percent}%"></div></div>
            <span class="muted">${missing ? `Faltantes: ${missing}` : "Todos al dia"}</span>
          </div>
          <div class="row-actions">
            <button class="btn btn-ghost btn-sm" data-action="edit-shared-expense" data-id="${escapeHTML(expense.id)}">Editar</button>
            <button class="btn btn-danger btn-sm" data-action="delete-shared-expense" data-id="${escapeHTML(expense.id)}">Eliminar</button>
          </div>
        </div>
      `;
    })
    .join(""));
}

function renderProjects() {
  const list = qs("#project-list");
  if (!list) return;
  if (!canPerform("tasks.view")) {
    setSafeHTML(list, '<div class="muted">No tienes permiso para ver proyectos.</div>');
    return;
  }
  if (state.projects.length === 0) {
    setSafeHTML(list, renderEmptyState(
      "Todavia no hay proyectos. Crea tu primer proyecto aqui.",
      "#project-form",
      "Crear proyecto"
    ));
    return;
  }

  setSafeHTML(list, state.projects
    .slice()
    .sort((a, b) => (a.dueDate || "9999-12-31").localeCompare(b.dueDate || "9999-12-31"))
    .map((project) => {
      const progress = getProjectProgress(project);
      const assignees = [
        ...(project.assignees || []).map(getUserName),
        ...(project.assignedRoles || []).map((role) => `Rol: ${role}`)
      ].filter(Boolean).join(", ") || "Sin asignar";
      const tasks = getProjectTasks(project).slice(0, 4);
      return `
        <div class="list-row project-row">
          <div class="row-meta">
            <strong>📁 ${escapeHTML(project.title)}</strong>
            <span class="muted">${escapeHTML(project.description || "Sin descripción")}</span>
            <span class="muted">Estado: ${taskStatusLabel(project.status)} | Prioridad: ${project.priority || "-"} | Límite: ${project.dueDate || "-"}</span>
            <span class="muted">Asignado: ${escapeHTML(assignees)}</span>
            <div class="progress"><div class="progress-bar" style="width: ${progress.percent}%"></div></div>
            <span class="muted-small">${progress.completed}/${progress.total} subtareas completadas (${progress.percent}%)</span>
            ${tasks.length > 0 ? `<div class="muted-small">Subtareas: ${tasks.map((task) => `${isTaskDone(task) ? "✅" : "⬜"} ${escapeHTML(task.title)}`).join(" · ")}</div>` : ""}
          </div>
          <div class="row-actions">
            <button class="btn btn-ghost btn-sm" data-action="edit-project" data-id="${escapeHTML(project.id)}">Editar</button>
            <button class="btn btn-ghost btn-sm" data-action="complete-project" data-id="${escapeHTML(project.id)}">Completar</button>
            <button class="btn btn-danger btn-sm" data-action="delete-project" data-id="${escapeHTML(project.id)}">Eliminar</button>
          </div>
        </div>
      `;
    })
    .join(""));
}

function renderResponsibilityTemplates() {
  const list = qs("#responsibility-template-list");
  if (!list) return;
  if (!canPerform("tasks.view")) {
    setSafeHTML(list, '<div class="muted">No tienes permiso para ver responsabilidades.</div>');
    return;
  }
  if (state.responsibilities.length === 0) {
    setSafeHTML(list, renderEmptyState(
      "Todavia no hay responsabilidades recurrentes.",
      "#responsibility-template-form",
      "Crear responsabilidad"
    ));
    return;
  }

  setSafeHTML(list, state.responsibilities
    .map((responsibility) => {
      const assignees = [
        ...(responsibility.assignees || []).map(getUserName),
        ...(responsibility.assignedRoles || []).map((role) => `Rol: ${role}`)
      ].filter(Boolean).join(", ") || "Sin asignar";
      const generatedCount = state.tasks.filter((task) => task.source?.domain === "responsibility" && task.source?.refId === responsibility.id).length;
      return `
        <div class="list-row">
          <div class="row-meta">
            <strong>🔁 ${escapeHTML(responsibility.title)}</strong>
            <span class="muted">${escapeHTML(responsibility.description || "Sin descripción")}</span>
            <span class="muted">Frecuencia: ${getRecurrenceLabel(responsibility.frequency)} | Desde: ${responsibility.anchorDate || "-"}</span>
            <span class="muted">Asignado: ${escapeHTML(assignees)} | Tareas generadas: ${generatedCount}</span>
          </div>
          <div class="row-actions">
            <button class="btn btn-ghost btn-sm" data-action="edit-responsibility-template" data-id="${escapeHTML(responsibility.id)}">Editar</button>
            <button class="btn btn-ghost btn-sm" data-action="generate-responsibility-template" data-id="${escapeHTML(responsibility.id)}">Generar hoy</button>
            <button class="btn btn-danger btn-sm" data-action="delete-responsibility-template" data-id="${escapeHTML(responsibility.id)}">Eliminar</button>
          </div>
        </div>
      `;
    })
    .join(""));
}

function renderTasks() {
  const list = qs("#task-inbox-list");
  if (!list) return;
  if (!canPerform("tasks.view")) {
    setSafeHTML(list, '<div class="muted">No tienes permiso para ver tareas.</div>');
    return;
  }

  const dateFilter = qs("#task-filter-date")?.value || "today";
  const assigneeFilter = qs("#task-filter-assignee")?.value || "";
  const originFilter = qs("#task-filter-origin")?.value || "all";
  const statusFilter = qs("#task-filter-status")?.value || "open";
  const categoryFilter = qs("#task-filter-category")?.value || "";

  const today = todayISO();
  const todayVal = dateValue(today);
  const end7 = addDays(today, 7);

  const tasks = activeTaskRecordsV2(state.tasks).flatMap(task => {
    if (!task.recurrence?.enabled) return [task];
    const from = dateFilter === "today" || dateFilter === "next7" ? today : getTaskDueDate(task);
    const until = dateFilter === "today" ? today : end7;
    return expandRecurrence(task, from, until).map(instance => taskForOccurrenceV2(task, instance.date));
  })
    .filter((task) => {
      if (!canViewTaskV2(task)) return false;
      const dueDate = getTaskDueDate(task);
      const dueVal = dueDate ? dateValue(dueDate) : null;
      if (dateFilter === "today" && dueDate !== today) return false;
      if (dateFilter === "next7" && (!dueDate || dueVal < todayVal || dueVal > dateValue(end7))) return false;
      if (dateFilter === "overdue" && (!dueDate || dueVal >= todayVal || !isTaskOpen(task))) return false;
      if (assigneeFilter && !getTaskAssignees(task).includes(assigneeFilter)) return false;
      if (statusFilter === "open" && !isTaskOpen(task)) return false;
      if (statusFilter !== "open" && statusFilter !== "all" && normalizeTaskStatus(task.status) !== statusFilter) return false;
      if (categoryFilter && (task.categoryId || "") !== categoryFilter) return false;
      if (originFilter === "operational" && task.category !== "operational") return false;
      if (originFilter === "derived" && task.category !== "derived") return false;
      if (["finance", "inventory", "plants", "pets", "project", "responsibility"].includes(originFilter)) {
        if ((task.source?.domain || "") !== originFilter) return false;
      }
      if (!isOwnerSession() && securityState.unlocked && securityState.currentUser) {
        const uid = securityState.currentUser.userId;
        if (task.visibility !== "homie" && !getTaskAssignees(task).includes(uid)) return false;
      }
      return true;
    })
    .sort((a, b) => {
      const dateA = getTaskDueDate(a) || "9999-12-31";
      const dateB = getTaskDueDate(b) || "9999-12-31";
      if (dateA !== dateB) return dateA.localeCompare(dateB);
      const timeA = getTaskDueTime(a) || "99:99";
      const timeB = getTaskDueTime(b) || "99:99";
      if (timeA !== timeB) return timeA.localeCompare(timeB);
      return (a.title || "").localeCompare(b.title || "");
    });

  if (tasks.length === 0) {
    setSafeHTML(list, renderEmptyState(
      "No hay tareas para este filtro.",
      "#task-open-create-btn",
      "Crear tarea"
    ));
    return;
  }

  setSafeHTML(list, tasks
    .slice(0, 100)
    .map((task) => {
      const assignees = getTaskAssignees(task)
        .map((id) => getUserName(id))
        .filter(Boolean)
        .join(", ") || "Sin asignar";
      const roleLabel = Array.isArray(task.assignedRoles) && task.assignedRoles.length > 0
        ? ` | Roles: ${task.assignedRoles.join(", ")}`
        : "";
      const sourceLabel = taskSourceLabelV2(task);
      const categoryMeta = (state.taskCategories || []).find((item) => item.id === task.categoryId);
      const categoryLabel = categoryMeta ? `${categoryMeta.icon || "🏷️"} ${categoryMeta.name}` : "";
      const project = task.projectId ? state.projects.find((item) => item.id === task.projectId) : null;
      const dueDate = getTaskDueDate(task) || "-";
      const dueTime = getTaskDueTime(task);
      return `
        <div class="list-row">
          <div class="row-meta">
            <strong>${dueTime ? `${dueTime} · ` : ""}${task.categoryIcon ? `${task.categoryIcon} ` : ""}${escapeHTML(task.title)}</strong>
            ${task.notes || task.description ? `<span class="muted">${escapeHTML(task.notes || task.description)}</span>` : ""}
            <span class="muted">${escapeHTML(friendlyDateV2(dueDate))} · ${taskStatusLabel(task.status)}</span>
            <span class="muted">${escapeHTML(assignees)} · ${escapeHTML(sourceLabel)}${categoryLabel ? ` · ${escapeHTML(categoryLabel)}` : ""}</span>
            ${project ? `<span class="muted-small">Proyecto: ${escapeHTML(project.title)}</span>` : ""}
          </div>
          <div class="row-actions">
            <button class="btn btn-ghost btn-sm" data-action="open-task-detail" data-id="${escapeHTML(task.id)}" data-date="${getTaskDueDate(task)}">Ver</button>
            <button class="btn btn-ghost btn-sm" data-action="done-task" data-id="${escapeHTML(task.id)}" data-date="${getTaskDueDate(task)}" ${!canCompleteTaskV2(task) || isTaskDone(task) ? "disabled" : ""}>${financialTaskV2(task) ? "Registrar abono" : "Completar"}</button>
          </div>
        </div>
      `;
    })
    .join(""));
}

function renderInventory() {
  const tbody = qs("#inventory-table tbody");
  if (!canPerform("inventory.view")) {
    setSafeHTML(tbody, '<tr><td colspan="7" class="muted">No tienes permiso para ver inventario.</td></tr>');
    return;
  }
  if (state.inventory.length === 0) {
    setSafeHTML(tbody, renderEmptyTableRow(
      7,
      "Todavia no hay productos. Crea tu primer producto aqui.",
      "#inventory-form",
      "Crear producto"
    ));
    return;
  }

  setSafeHTML(tbody, state.inventory
    .map(
      (item) => {
        const isLow = Number(item.minQuantity || 0) > 0 && Number(item.quantity || 0) <= Number(item.minQuantity || 0);
        return `
        <tr class="${isLow ? "row-warning" : ""}">
          <td>${escapeHTML(item.name)}${isLow ? '<div class="muted-small">⚠️ Stock bajo</div>' : ""}</td>
          <td>${escapeHTML(item.category || "-")}</td>
          <td>${item.quantity || 0}</td>
          <td>${escapeHTML(item.unit || "-")}</td>
          <td>${item.minQuantity || 0}</td>
          <td>${item.lastPurchasePrice ? formatAmount(item.lastPurchasePrice) : "-"}</td>
          <td>
            <button class="btn btn-ghost btn-sm" data-action="to-shopping" data-id="${escapeHTML(item.id)}">A compras</button>
            ${isLow ? `<button class="btn btn-ghost btn-sm" data-action="create-inventory-task" data-id="${escapeHTML(item.id)}">Crear tarea</button>` : ""}
            <button class="btn btn-ghost btn-sm" data-action="edit-inventory" data-id="${escapeHTML(item.id)}">Editar</button>
            <button class="btn btn-danger btn-sm" data-action="delete-inventory" data-id="${escapeHTML(item.id)}">Eliminar</button>
          </td>
        </tr>
      `;
      }
    )
    .join(""));
}

function renderShopping() {
  const list = qs("#shopping-list");
  const totalEstimatedEl = qs("#shopping-estimated-total");
  if (!canPerform("inventory.view")) {
    setSafeHTML(list, '<div class="muted">No tienes permiso para ver compras.</div>');
    if (totalEstimatedEl) totalEstimatedEl.textContent = formatAmount(0);
    return;
  }
  const mainList = getMainShoppingList();
  const totalEstimated = (mainList.items || []).reduce((sum, item) => {
    return sum + getShoppingLineTotal(item);
  }, 0);
  if (totalEstimatedEl) {
    totalEstimatedEl.textContent = formatAmount(totalEstimated);
  }
  if (!mainList.items || mainList.items.length === 0) {
    setSafeHTML(list, renderEmptyState(
      "Todavia no hay items de compra. Crea tu primer item aqui.",
      "#shopping-form",
      "Agregar item"
    ));
    updateShoppingBudgetComparison();
    return;
  }

  setSafeHTML(list, mainList.items
    .map(
      (item) => `
        <div class="list-row">
          <label class="checkbox-row">
            <input type="checkbox" data-action="toggle-shopping" data-id="${escapeHTML(item.id)}" ${item.done ? "checked" : ""} />
            <span>${escapeHTML(item.name)} (${item.quantity || 0} ${escapeHTML(item.unit || "")}) · Estimado: ${formatAmount(getShoppingLineTotal(item))}</span>
          </label>
          ${item.linkedInventoryId ? `<span class="muted-small">Inventario: ${escapeHTML(state.inventory.find((inv) => inv.id === item.linkedInventoryId)?.name || "vinculado")}</span>` : ""}
          ${item.linkedBudgetId ? `<span class="muted-small">Presupuesto: ${escapeHTML(state.budgets.find((budget) => budget.id === item.linkedBudgetId)?.title || "vinculado")}</span>` : ""}
          <div class="row-actions">
            <button class="btn btn-danger btn-sm" data-action="delete-shopping" data-id="${escapeHTML(item.id)}">Eliminar</button>
          </div>
        </div>
      `
    )
    .join(""));
  updateShoppingBudgetComparison();
}

function updateShoppingBudgetComparison() {
  const result = qs("#shopping-budget-result");
  const select = qs("#shopping-budget-compare");
  if (!result || !select) return;
  if (!select.value) {
    result.textContent = "";
    return;
  }
  const budget = state.budgets.find((item) => item.id === select.value);
  if (!budget) {
    result.textContent = "";
    return;
  }
  const list = getMainShoppingList();
  const estimated = (list.items || []).reduce((sum, item) => {
    return sum + getShoppingLineTotal(item);
  }, 0);
  const metrics = getBudgetMetrics(budget);
  const estimatedRemaining = metrics.remaining - estimated;
  setSafeHTML(result, `
    <span>Presupuesto: ${formatAmount(metrics.assigned)}</span>
    <span>Gastado: ${formatAmount(metrics.spent)}</span>
    <span>Restante actual: ${formatAmount(metrics.remaining)}</span>
    <span>Estimado de lista: ${formatAmount(estimated)}</span>
    <strong>Restante si confirmas: ${formatAmount(estimatedRemaining)}</strong>
  `);
}

function renderPlants() {
  const list = qs("#plant-list");
  if (!canPerform("care.view")) { list.textContent = "Este perfil no tiene acceso a cuidados."; return; }
  if (state.plants.length === 0) {
    setSafeHTML(list, renderEmptyState(
      "Todavia no hay plantas. Crea tu primera planta aqui.",
      "#plant-form",
      "Crear planta"
    ));
    return;
  }

  setSafeHTML(list, state.plants
    .map(
      (plant) => `
        <div class="list-row">
          <div class="row-meta">
            <strong>${escapeHTML(plant.name)}</strong>
            <span class="muted">Ubicacion: ${escapeHTML(plant.location || "-")}</span>
            <span class="muted">Riego cada ${plant.waterEveryDays || 0} dias | Ultimo: ${plant.lastWatered || "-"}</span>
          </div>
          <div class="row-actions">
            <button class="btn btn-ghost btn-sm" data-action="water-plant" data-id="${escapeHTML(plant.id)}">Regada hoy</button>
            <button class="btn btn-ghost btn-sm" data-action="edit-plant" data-id="${escapeHTML(plant.id)}">Editar</button>
            <button class="btn btn-danger btn-sm" data-action="delete-plant" data-id="${escapeHTML(plant.id)}">Eliminar</button>
          </div>
        </div>
      `
    )
    .join(""));
}

function renderPets() {
  const list = qs("#pet-list");
  if (!canPerform("care.view")) { list.textContent = "Este perfil no tiene acceso a cuidados."; return; }
  if (state.pets.length === 0) {
    setSafeHTML(list, renderEmptyState(
      "Todavia no hay mascotas. Crea tu primera mascota aqui.",
      "#pet-form",
      "Crear mascota"
    ));
    return;
  }

  setSafeHTML(list, state.pets
    .map(
      (pet) => `
        <div class="list-row">
          <div class="row-meta">
            <strong>${escapeHTML(pet.name)}</strong>
            <span class="muted">Tipo: ${escapeHTML(pet.type || "-")}</span>
            <span class="muted">Comidas: ${escapeHTML(pet.feedingInfo || "-")}</span>
            <span class="muted">Veterinario: ${escapeHTML(pet.vet || "-")}</span>
            <span class="muted">Vacuna: ${pet.vaccineDate || "-"} | Grooming: ${pet.groomingDate || "-"}</span>
          </div>
          <div class="row-actions">
            <button class="btn btn-ghost btn-sm" data-action="edit-pet" data-id="${escapeHTML(pet.id)}">Editar</button>
            <button class="btn btn-danger btn-sm" data-action="delete-pet" data-id="${escapeHTML(pet.id)}">Eliminar</button>
          </div>
        </div>
      `
    )
    .join(""));
}

function renderNotes() {
  const list = qs("#note-list");
  const pinnedList = qs("#note-pinned-list");
  if (!list || !pinnedList) return;
  if (!canPerform("notes.view")) {
    setSafeHTML(list, '<div class="muted">No tienes permiso para ver notas.</div>');
    setSafeHTML(pinnedList, "");
    return;
  }
  const visibleNotes = state.notes.filter(canViewNote);
  if (visibleNotes.length === 0) {
    setSafeHTML(pinnedList, '<div class="muted">Sin notas fijadas.</div>');
    setSafeHTML(list, renderEmptyState(
      "Todavia no hay notas. Crea tu primera nota aqui.",
      "#note-form",
      "Crear nota"
    ));
    return;
  }

  const sortedNotes = visibleNotes
    .slice()
    .sort((a, b) => {
      if (Boolean(b.pinned) !== Boolean(a.pinned)) return Number(b.pinned) - Number(a.pinned);
      return String(b.updatedAt || b.createdAt || "").localeCompare(String(a.updatedAt || a.createdAt || ""));
    });
  const pinnedNotes = sortedNotes.filter((note) => note.pinned);
  const regularNotes = sortedNotes.filter((note) => !note.pinned);
  const renderNoteCards = (notes) => notes
    .map(
      (note) => `
        <div class="note-card">
          <h4>${note.pinned ? "📌 " : ""}${escapeHTML(note.title)}</h4>
          <p>${escapeHTML(note.content || "")}</p>
          <div class="note-tags">Etiquetas: ${escapeHTML(note.tags || "-")}</div>
          <div class="muted-small">${(note.visibility || "homie") === "private" ? "Privada" : "Homie"}${Array.isArray(note.linkedRoles) && note.linkedRoles.length ? ` · Roles: ${note.linkedRoles.join(", ")}` : ""}</div>
          ${note.linkedEntity ? `<div class="muted-small">Vinculada a: ${escapeHTML(note.linkedEntity.label || note.linkedEntity.id)}</div>` : ""}
          <div class="row-actions">
            <button class="btn btn-ghost btn-sm" data-action="toggle-pin-note" data-id="${escapeHTML(note.id)}">${note.pinned ? "Desfijar" : "Fijar"}</button>
            <button class="btn btn-ghost btn-sm" data-action="edit-note" data-id="${escapeHTML(note.id)}">Editar</button>
            <button class="btn btn-danger btn-sm" data-action="delete-note" data-id="${escapeHTML(note.id)}">Eliminar</button>
          </div>
        </div>
      `
    )
    .join("");

  setSafeHTML(pinnedList, pinnedNotes.length > 0
    ? renderNoteCards(pinnedNotes)
    : '<div class="muted">Sin notas fijadas.</div>');
  setSafeHTML(list, regularNotes.length > 0
    ? renderNoteCards(regularNotes)
    : '<div class="muted">No hay otras notas.</div>');
}

function getSharedExpenseCustomSplitValues() {
  const values = {};
  qsa("#shared-expense-custom input[data-roommate]").forEach((input) => {
    const roommateId = input.dataset.roommate;
    const raw = input.value.trim();
    if (raw === "") return;
    values[roommateId] = Number(raw) || 0;
  });
  return values;
}
