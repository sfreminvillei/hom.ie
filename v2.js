/* Hom.ie v2 — household flows, persistence and accessible interaction. */
let saveQueueV2 = Promise.resolve();
let saveTimerV2;
let envelopeSnapshotV2 = "";
let persistedSnapshotV2 = "";
let saveBusyV2 = 0;
let saveErrorV2 = "";
let detailContextV2 = null;
let activeModalV2 = null;
let returnFocusV2 = null;
let inventoryViewV2 = "shopping";
let checkoutV2 = null;
let undoV2 = null;

function escapeHTML(value) {
  return String(value ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}
function setSafeHTML(element, markup) {
  if (!element) return;
  if (!window.DOMPurify) { element.textContent = "No se pudo cargar la interfaz. Recargá la página."; return; }
  const config = {USE_PROFILES:{html:true}, FORBID_TAGS:["style","script","iframe","object","embed"], FORBID_ATTR:["srcdoc"], RETURN_DOM_FRAGMENT:true};
  const tag = element.tagName.toLowerCase();
  if (["tbody","thead","tfoot"].includes(tag)) {
    const fragment = DOMPurify.sanitize(`<table><${tag}>${String(markup ?? "")}</${tag}></table>`,config);
    element.replaceChildren(...(fragment.querySelector(tag)?.childNodes || []));
  } else element.replaceChildren(DOMPurify.sanitize(String(markup ?? ""),config));
}
function friendlyDateV2(date) {
  if (!date) return "Sin fecha";
  const formatted = new Date(`${date}T12:00:00`).toLocaleDateString("es-CR", {weekday:"short",day:"numeric",month:"short"});
  return date === todayISO() ? `Hoy · ${formatted}` : formatted;
}
function updateSaveStatusV2() {
  const status = qs("#save-status-v2");
  if (!status) return;
  const dirty = securityState.unlocked && JSON.stringify(state) !== persistedSnapshotV2;
  status.dataset.state = saveErrorV2 ? "error" : saveBusyV2 ? "saving" : dirty ? "pending" : "saved";
  status.textContent = !securityState.unlocked ? "Archivo local cifrado" : saveErrorV2 ? "No se pudo guardar" : saveBusyV2 ? "Guardando…" : dirty ? "Cambios sin guardar" : "Guardado en este dispositivo";
  const button = qs("#save-now-v2");
  if (button) { button.hidden = !securityState.unlocked; button.disabled = saveBusyV2 > 0; }
}
async function saveNowV2() {
  clearTimeout(saveTimerV2);
  if (!securityState.unlocked || !securityState.envelope) return true;
  saveBusyV2++; saveErrorV2 = ""; updateSaveStatusV2();
  try {
    await syncEnvelopeDataFromState();
    persistEncryptedEnvelope();
    return true;
  } catch (error) {
    saveErrorV2 = error.message || "Error de almacenamiento";
    showToast("No se pudo guardar. Conservá esta pestaña abierta y exportá una copia desde Ajustes.", "error");
    return false;
  } finally { saveBusyV2--; updateSaveStatusV2(); }
}
async function prepareLeaveV2() {
  clearTimeout(saveTimerV2);
  if (!securityState.unlocked) return true;
  if (uiState.autoSaveEnabled) return saveNowV2();
  if (JSON.stringify(state) !== persistedSnapshotV2) {
    return window.confirm("Hay cambios sin guardar. ¿Querés descartarlos y salir? Cancelá para usar Guardar ahora o exportar una copia.");
  }
  return true;
}
function canViewTaskV2(task) {
  if (!task || !canPerform("tasks.view")) return false;
  const domain = task.source?.domain;
  if (domain === "finance" && !canPerform("finance.view")) return false;
  if (domain === "inventory" && !canPerform("inventory.view")) return false;
  return task.visibility !== "private" || isOwnerSession() || getTaskAssignees(task).includes(securityState.currentUser?.userId);
}
function occurrenceStatusV2(task, date) {
  const saved = task.occurrenceStates?.[date];
  if (saved) return normalizeTaskStatus(typeof saved === "string" ? saved : saved.status);
  return task.recurrence?.enabled && date !== getTaskDueDate(task) ? "todo" : normalizeTaskStatus(task.status);
}
function taskForOccurrenceV2(task, date) {
  if (!task.recurrence?.enabled) return {...task};
  const span = Math.max(60000, new Date(task.end) - new Date(task.start));
  const start = task.allDay ? normalizeDayStartIso(date) : toIsoDateTime(date, isoToTime(task.start) || "09:00");
  const override = task.occurrenceOverrides?.[date] || {};
  return {...task, start, end:task.allDay ? normalizeDayEndIso(date) : new Date(new Date(start).getTime() + span).toISOString(), ...override,
    status:occurrenceStatusV2(task,date), due:{date,time:(override.allDay ?? task.allDay) ? null : isoToTime(override.start || start),allDay:override.allDay ?? task.allDay}, dueDate:date, occurrenceDate:date};
}
function financialTaskV2(task) {
  const kind = task.sourceAction || task.source?.refType || task.source?.kind;
  return (task.sourceModule === "finance" || task.source?.domain === "finance") && ["recurringExpenseContribution","sharedExpense"].includes(kind);
}
function canCompleteTaskV2(task) {
  return canViewTaskV2(task) && canPerform("tasks.complete") && (!financialTaskV2(task) || canPerform("finance.addExpense"));
}
function completeTaskFromUIV2(task, date) {
  if (!canCompleteTaskV2(task)) { showToast("Este perfil no puede completar esta acción.","error"); return false; }
  date = date || getTaskDueDate(task);
  if (occurrenceStatusV2(task,date) === "done") return true;
  if (financialTaskV2(task) && occurrenceStatusV2(task,date) !== "done") {
    const amount = Number(task.detailsByOrigin?.finance?.targetAmount || task.payment?.amount || 0);
    if (!window.confirm(`Registrar abono para «${task.title}».\nSe registrará el importe pendiente, hasta ${formatAmount(amount)}, con fecha ${friendlyDateV2(date)}. Esto actualiza tus registros; no transfiere dinero. ¿Continuar?`)) return false;
  }
  const previous = {status:occurrenceStatusV2(task,date), plants:deepClone(state.plants), pets:deepClone(state.pets)};
  setTaskStatus(task,"done",date);
  const source = task.source || {};
  if (source.domain === "plants" && source.refType === "plant-care") {
    const plant = state.plants.find(p=>p.id === source.refId);
    if (plant) {plant.lastWatered = date; recordCareV2("plant",plant,"Riego",date);}
  }
  if (source.domain === "pets") {
    const pet = state.pets.find(p=>p.id === source.refId);
    if (pet) recordCareV2("pet",pet,source.refType?.startsWith("pet-care") ? "Alimentación" : task.title,date);
  }
  if (!financialTaskV2(task)) {
    undoV2 = {type:"task",taskId:task.id,date,previous,careId: (source.domain === "plants" ? state.plants : source.domain === "pets" ? state.pets : []).find(x=>x.id===source.refId)?.careHistory?.at(-1)?.id};
    qs("#undo-v2").hidden = false;
    qs("#undo-message-v2").textContent = `Completada: ${task.title}`;
  }
  return true;
}
function commitTaskEditV2(task, payload) {
  if (!canViewTaskV2(task) || !canPerform("tasks.edit")) return false;
  const date = detailContextV2?.date || getTaskDueDate(task);
  const previousStatus = occurrenceStatusV2(task,date);
  if (financialTaskV2(task)) {
    if (!canPerform("finance.addExpense")) { showToast("No tenés permiso para modificar un abono.","error"); return false; }
    if (payload.status !== "done" && getAbonos().some(a=>a.taskId === task.id)) {
      showToast("Esta tarea tiene un abono registrado. Revisalo primero en Finanzas → Abonos.","error"); return false;
    }
    if ((payload.status === "done" || payload.payment?.paid) && previousStatus !== "done") {
      if (!completeTaskFromUIV2(task,date)) return false;
      payload.status = "done";
    }
  }
  if (task.recurrence?.enabled && qs("#task-edit-scope-v2")?.value === "occurrence") {
    const fields = ["title","notes","description","priority","assignees","relatedUsers","categoryId","visibility"];
    task.occurrenceOverrides ||= {};
    task.occurrenceOverrides[date] = Object.fromEntries(fields.map(key=>[key,payload[key]]));
    // A date belongs to the occurrence identity. Time can change without moving its series.
    task.occurrenceOverrides[date].start = toIsoDateTime(date,payload.allDay ? "00:00" : isoToTime(payload.start));
    task.occurrenceOverrides[date].allDay = payload.allDay;
    const duration = Math.max(60000, new Date(payload.end) - new Date(payload.start));
    task.occurrenceOverrides[date].end = payload.allDay ? normalizeDayEndIso(date) : new Date(new Date(task.occurrenceOverrides[date].start).getTime() + duration).toISOString();
    setTaskStatus(task,payload.status,date);
  } else {
    Object.assign(task,payload);
    // Saving the series changes its rule, not the completed state of every date.
    if (task.recurrence?.enabled) setTaskStatus(task,payload.status,date);
    else { task.completed = payload.status === "done"; task.completedAt = task.completed ? nowISO() : null; }
  }
  recurrenceCache.clear();
  return true;
}
function prepareTaskModalV2(task) {
  const scope = qs("#task-scope-row-v2");
  scope.hidden = !task.recurrence?.enabled;
  qs("#task-edit-scope-v2").value = "occurrence";
  qs("#task-detail-title").textContent = task.recurrence?.enabled ? `Tarea · ${friendlyDateV2(detailContextV2.date)}` : "Detalle de tarea";
  const canEdit = canPerform("tasks.edit") && canViewTaskV2(task);
  qsa("#task-detail-modal input, #task-detail-modal select, #task-detail-modal textarea").forEach(input => input.disabled = !canEdit);
  qs("#task-detail-save-btn").hidden = !canEdit;
  qs("#task-detail-delete-btn").hidden = !canEdit || task.category === "derived";
  qs("#task-detail-delete-btn").textContent = task.recurrence?.enabled ? "Eliminar serie" : "Eliminar tarea";
  syncTaskModalFieldsV2();
  qs("#task-detail-modal details")?.removeAttribute("open");
  detailContextV2.initial = taskModalSignatureV2();
  syncModalV2();
}
function syncTaskModalFieldsV2() {
  for (const prefix of ["task","task-detail"]) {
    const allDay = qs(`#${prefix}-all-day`)?.checked;
    for (const suffix of ["start-time","end-time","end-date"]) {
      const field = qs(`#${prefix}-${suffix}`);
      if (field) { field.closest(".form-row").hidden = Boolean(allDay); field.disabled = Boolean(allDay) || !canPerform(prefix === "task" ? "tasks.create" : "tasks.edit"); }
    }
    const frequency = qs(`#${prefix}-frequency`)?.value;
    const noRepeat = !frequency || ["none","once"].includes(frequency);
    for (const suffix of ["recurrence-start-date","recurrence-end-date"]) {
      const field = qs(`#${prefix}-${suffix}`);
      if (field) field.closest(".section-grid").hidden = noRepeat;
    }
  }
  const occurrence = !!detailContextV2 && !qs("#task-scope-row-v2").hidden && qs("#task-edit-scope-v2").value === "occurrence";
  if (qs("#task-detail-frequency")) qs("#task-detail-frequency").disabled = occurrence || !canPerform("tasks.edit");
  if (qs("#task-detail-start-date")) qs("#task-detail-start-date").disabled = occurrence || !canPerform("tasks.edit");
}
function taskModalSignatureV2() {
  return JSON.stringify(qsa("#task-detail-modal input, #task-detail-modal select, #task-detail-modal textarea").map(e=>e.type === "checkbox" ? e.checked : e.multiple ? [...e.selectedOptions].map(x=>x.value) : e.value));
}
function closeModalV2(modal) {
  if (modal.id === "task-detail-modal" && detailContextV2?.initial !== taskModalSignatureV2() && !window.confirm("¿Descartar los cambios de esta tarea?")) return;
  if (modal.id === "welcome-modal") { qs("#modal-back-btn")?.click(); return; }
  modal.classList.add("hidden");
  syncModalV2();
}
function visibleFocusablesV2(modal) {
  return [...modal.querySelectorAll('button:not([disabled]), input:not([type="hidden"]):not([disabled]), select:not([disabled]), textarea:not([disabled]), summary, a[href], [tabindex="0"]')].filter(e=>e.getClientRects().length && !e.closest('[hidden]'));
}
function syncModalV2() {
  const modal = qsa(".modal-overlay").filter(e=>!e.classList.contains("hidden")).pop() || null;
  if (modal === activeModalV2) return;
  const previous = activeModalV2;
  if (!previous && modal) returnFocusV2 = document.activeElement;
  activeModalV2 = modal;
  for (const child of document.body.children) {
    if (["SCRIPT","STYLE"].includes(child.tagName)) continue;
    child.inert = !!modal && child !== modal && child.id !== "toast-region";
  }
  document.body.classList.toggle("modal-open-v2",!!modal);
  if (modal) {
    const target = visibleFocusablesV2(modal)[0] || modal;
    modal.setAttribute("tabindex","-1"); target.focus({preventScroll:true});
  } else if (previous && returnFocusV2?.isConnected) returnFocusV2.focus({preventScroll:true});
}
function setInventoryViewV2(view) {
  inventoryViewV2 = view === "stock" ? "stock" : "shopping";
  qsa("[data-inventory-view-v2]").forEach(el => el.hidden = el.dataset.inventoryViewV2 !== inventoryViewV2);
  qsa("[data-inventory-tab-v2]").forEach(el => {const active=el.dataset.inventoryTabV2 === inventoryViewV2;el.classList.toggle("active",active);el.setAttribute("aria-selected",String(active));});
}
function revealFormV2(id) {
  const form = qs(id);
  if (!form) return;
  let parent = form.parentElement;
  while (parent) { if (parent.tagName === "DETAILS") parent.open=true; parent=parent.parentElement; }
  form.querySelector('input:not([type="hidden"]), textarea, select')?.focus();
  form.scrollIntoView({block:"nearest",behavior:"smooth"});
}
function renderInventory() {
  const tbody = qs("#inventory-table tbody");
  if (!canPerform("inventory.view")) {setSafeHTML(tbody,'<tr><td colspan="7">Este perfil no tiene acceso al inventario.</td></tr>');return;}
  const query = normalizeNameKey(qs("#inventory-search-v2")?.value || "");
  const lowOnly = qs("#inventory-low-v2")?.checked;
  const items = state.inventory.filter(item=>(!query || normalizeNameKey(`${item.name} ${item.category}`).includes(query)) && (!lowOnly || Number(item.quantity)<=Number(item.minQuantity)));
  qs("#inventory-count-v2").textContent = `${items.length} productos · ${state.inventory.filter(i=>Number(i.minQuantity)>0 && Number(i.quantity)<=Number(i.minQuantity)).length} por reponer`;
  const edit = canPerform("inventory.edit");
  const e=escapeHTML;
  setSafeHTML(tbody, items.length ? items.map(item=>{
    const low=Number(item.minQuantity)>0 && Number(item.quantity)<=Number(item.minQuantity);
    const inList=getMainShoppingList().items.some(i=>i.linkedInventoryId===item.id);
    return `<tr class="inventory-product ${low?'stock-low':''}"><td data-label="Producto"><strong>${e(item.name)}</strong><span class="stock-badge ${low?'low':'ok'}">${low?'Por reponer':'Disponible'}</span></td><td data-label="Categoría">${e(item.category || 'General')}</td><td data-label="Cantidad" class="stock-quantity">${e(item.quantity)} <span class="mobile-unit">${e(item.unit)}</span></td><td data-label="Unidad" class="stock-unit">${e(item.unit || 'unidad')}</td><td data-label="Mínimo">${e(item.minQuantity)} ${e(item.unit)}</td><td data-label="Último precio">${e(item.lastPurchasePrice ? formatAmount(item.lastPurchasePrice):'Sin precio')}</td><td class="inventory-actions"><button type="button" class="btn btn-sm ${inList?'btn-ghost':''}" data-action="to-shopping" data-id="${e(item.id)}" ${!edit?'disabled':''}>${inList?'En la lista ↗':'Añadir a compras'}</button><details class="action-menu"><summary aria-label="Más opciones para ${e(item.name)}">Más opciones</summary><div><button class="btn btn-ghost btn-sm" data-action="edit-inventory" data-id="${e(item.id)}" ${!edit?'disabled':''}>Editar producto</button>${low?`<button class="btn btn-ghost btn-sm" data-action="create-inventory-task" data-id="${e(item.id)}" ${!canPerform('tasks.create')?'disabled':''}>Crear tarea</button>`:''}<button class="btn btn-danger btn-sm" data-action="delete-inventory" data-id="${e(item.id)}" ${!edit?'disabled':''}>Eliminar producto</button></div></details></td></tr>`;
  }).join('') : '<tr><td colspan="7"><div class="empty-state"><strong>No hay productos en esta vista</strong><p>Agregá un producto o probá con otro filtro.</p><button class="btn" data-v2-reveal="#inventory-form">Agregar producto</button></div></td></tr>');
}
function addInventoryToShoppingV2(item) {
  if (!guardPermission("inventory.edit","Este perfil no puede editar compras.")) return;
  const list=getMainShoppingList();
  if (list.items.some(i=>i.linkedInventoryId===item.id)) {setInventoryViewV2("shopping");return;}
  const target=Number(item.reserveQuantity || item.minQuantity || 0);
  const quantity=Math.max(0,Math.round((target-Number(item.quantity || 0))*1000)/1000) || 1;
  list.items.push({id:generateId('sl-item'),name:item.name,quantity,unit:item.unit || '',estimatedPrice:Number(item.estimatedCurrentPrice || item.lastPurchasePrice || 0),linkedInventoryId:item.id,done:false});
  renderAll();showToast(`${item.name}: ${quantity} ${item.unit || ''} añadido a compras.`);
}
function renderShopping() {
  const list=qs('#shopping-list');
  if (!canPerform('inventory.view')) {list.textContent='Este perfil no tiene acceso a compras.';return;}
  const items=getMainShoppingList().items || [];
  const checked=items.filter(i=>i.done);
  qs('#shopping-estimated-total').textContent=formatAmount(items.reduce((a,b)=>a+getShoppingLineTotal(b),0));
  qs('#shopping-progress-v2').textContent=items.length ? `${checked.length} de ${items.length} productos marcados`:'Tu próxima compra empieza aquí';
  qs('#shopping-apply-expense').disabled=!checked.length || !canPerform('finance.addExpense') || !canPerform('inventory.edit');
  qs('#shopping-update-inventory').disabled=!checked.length || !canPerform('inventory.edit');
  const e=escapeHTML;
  const rows=(arr)=>arr.map(item=>`<div class="shopping-row ${item.done?'is-done':''}"><label class="shopping-check"><input type="checkbox" data-action="toggle-shopping" data-id="${e(item.id)}" ${item.done?'checked':''} ${!canPerform('inventory.edit')?'disabled':''}><span><strong>${e(item.name)}</strong><small>${e(item.quantity)} ${e(item.unit || 'unidad')} · ${e(formatAmount(getShoppingLineTotal(item)))} estimado</small></span></label><button type="button" class="icon-button" data-action="delete-shopping" data-id="${e(item.id)}" aria-label="Quitar ${e(item.name)} de compras" ${!canPerform('inventory.edit')?'disabled':''}>×</button></div>`).join('');
  setSafeHTML(list,items.length?rows(items.filter(i=>!i.done))+(checked.length?`<details class="purchased-group" open><summary>En el carrito · ${checked.length}</summary>${rows(checked)}</details>`:''):'<div class="empty-state"><span class="empty-icon" aria-hidden="true">🛍️</span><strong>La lista está lista para vos</strong><p>Escribí lo que necesitás o añadilo desde Inventario.</p></div>');
  updateShoppingBudgetComparison();
}
function unitInfoV2(value) {
  const key=normalizeNameKey(value || 'unidad').replace(/\.$/,'');
  const map={kg:['mass',1000],kilogramo:['mass',1000],kilogramos:['mass',1000],g:['mass',1],gramos:['mass',1],l:['volume',1000],litro:['volume',1000],litros:['volume',1000],ml:['volume',1],unidad:['count',1],unidades:['count',1],ud:['count',1]};
  return map[key] || [key,1];
}
function inventoryPurchasePlanV2(items) {
  return items.map(item=>{
    const qty=Number(item.quantity), price=Number(item.estimatedPrice);
    if (!Number.isFinite(qty) || qty<=0 || !Number.isFinite(price) || price<0) throw Error(`Revisá cantidad y precio de ${item.name}.`);
    const target=item.linkedInventoryId ? state.inventory.find(i=>i.id===item.linkedInventoryId) : state.inventory.find(i=>normalizeNameKey(i.name)===normalizeNameKey(item.name) && unitInfoV2(i.unit)[0]===unitInfoV2(item.unit)[0]);
    if (item.linkedInventoryId && !target) throw Error(`El producto vinculado a ${item.name} ya no existe. Revisá el vínculo.`);
    const from=unitInfoV2(item.unit),to=unitInfoV2(target?.unit || item.unit);
    if (target && from[0]!==to[0]) throw Error(`${item.name}: no se puede sumar ${item.unit} a ${target.unit}. Corregí la unidad antes de confirmar.`);
    return {item,target,quantity:qty*from[1]/to[1],unitPrice:price*to[1]/from[1]};
  });
}
function applyShoppingItemsToInventory(items) {
  const plan=inventoryPurchasePlanV2(items); // Validate the complete operation before any mutation.
  for (const {item,target,quantity,unitPrice} of plan) {
    const inventory=target || normalizeInventoryItem({id:generateId('i'),name:item.name,quantity:0,unit:item.unit || 'unidad',category:'Compras'});
    if (!target) state.inventory.push(inventory);
    inventory.quantity=Math.round((Number(inventory.quantity || 0)+quantity)*1000000)/1000000;
    inventory.lastPurchasePrice=unitPrice;inventory.estimatedCurrentPrice=unitPrice;inventory.lastPurchaseDate=todayISO();
  }
}
function openCheckoutV2(withExpense) {
  if (!canPerform('inventory.edit') || (withExpense&&!canPerform('finance.addExpense'))) return;
  const items=getPurchasedShoppingItems();
  if (!items.length) {showToast('Marcá primero los productos que compraste.','error');return;}
  checkoutV2={items:deepClone(items),signature:JSON.stringify(items),withExpense};
  qs('#checkout-title-v2').textContent=withExpense?'Revisar compra':'Actualizar inventario';
  qs('#checkout-explanation-v2').textContent=withExpense?'Confirmá las cantidades y los precios unitarios reales. Al finalizar se sumarán al inventario y se registrará un gasto.':'Confirmá las cantidades. Se sumarán al inventario y se retirarán de la lista; no se registrará un gasto.';
  const e=escapeHTML;
  setSafeHTML(qs('#checkout-items-v2'),items.map((item,index)=>`<fieldset class="checkout-item"><legend>${e(item.name)}</legend><div class="section-grid two-col"><div class="form-row"><label for="checkout-qty-${index}">Cantidad (${e(item.unit || 'unidad')})</label><input id="checkout-qty-${index}" type="number" min="0.001" step="any" value="${Number(item.quantity)}" data-checkout-index="${index}" data-checkout-key="quantity" required></div><div class="form-row"><label for="checkout-price-${index}">Precio real por ${e(item.unit || 'unidad')}</label><input id="checkout-price-${index}" type="number" min="0" step="any" value="${Number(item.estimatedPrice || 0)}" data-checkout-index="${index}" data-checkout-key="estimatedPrice" required></div><div class="form-row"><label for="checkout-unit-${index}">Unidad comprada</label><input id="checkout-unit-${index}" data-checkout-index="${index}" data-checkout-key="unit" value="${e(item.unit || 'unidad')}" required></div><div class="form-row"><label for="checkout-link-${index}">Producto en inventario</label><select id="checkout-link-${index}" data-checkout-index="${index}" data-checkout-key="linkedInventoryId"><option value="">Buscar por nombre o crear producto</option>${state.inventory.map(inv=>`<option value="${e(inv.id)}" ${inv.id===item.linkedInventoryId?'selected':''}>${e(inv.name)} (${e(inv.unit || 'unidad')})</option>`).join('')}</select></div></div></fieldset>`).join(''));
  qs('#checkout-error-v2').textContent=''; updateCheckoutTotalV2();
  qs('#checkout-modal-v2').classList.remove('hidden');syncModalV2();
}
function updateCheckoutTotalV2() {
  if (!checkoutV2) return;
  qs('#checkout-total-v2').textContent=formatAmount(checkoutV2.items.reduce((sum,item)=>sum+getShoppingLineTotal(item),0));
}
function confirmCheckoutV2(event) {
  event.preventDefault();
  if (!checkoutV2 || !canPerform('inventory.edit') || (checkoutV2.withExpense&&!canPerform('finance.addExpense'))) return;
  try {
    if (JSON.stringify(getPurchasedShoppingItems())!==checkoutV2.signature) throw Error('La lista cambió. Cerrá la revisión y abrila nuevamente.');
    inventoryPurchasePlanV2(checkoutV2.items);
    const before=deepClone({inventory:state.inventory,expenses:state.expenses,shoppingLists:state.shoppingLists});
    try {
      applyShoppingItemsToInventory(checkoutV2.items);
      const expense=checkoutV2.withExpense ? createExpenseFromShoppingItems(checkoutV2.items):null;
      if (expense) expense.checkoutId=generateId('purchase');
      const ids=new Set(checkoutV2.items.map(i=>i.id));
      getMainShoppingList().items=getMainShoppingList().items.filter(i=>!ids.has(i.id));
      checkoutV2=null; // Consumed once, before rendering or saving.
      qs('#checkout-modal-v2').classList.add('hidden');syncModalV2();renderAll();
      showToast(expense?'Compra registrada e inventario actualizado.':'Inventario actualizado. No se registró un gasto.');
    } catch(error) {Object.assign(state,before);throw error;}
  } catch(error) {qs('#checkout-error-v2').textContent=error.message;}
}
function recordCareV2(type,entity,action,date) {
  entity.careHistory ||= [];
  entity.careHistory.push({id:generateId('care'),action,date,at:nowISO(),userId:securityState.currentUser?.userId || activeProfileId});
  entity.careHistory=entity.careHistory.slice(-100);
}
function renderCalendarEventRow(event, doneAction='') {
  const task=state.tasks.find(t=>t.id===event.id);
  const allowed=canCompleteTaskV2(task);
  const e=escapeHTML;
  return `<div class="calendar-event-row ${event.status==='done'?'is-done':''}"><div class="calendar-event-icon" aria-hidden="true">${e(getCalendarEventIcon(event))}</div><div class="row-meta"><button type="button" class="task-title-button" data-action="open-task-detail" data-id="${e(event.id)}" data-date="${e(event.date)}">${e(event.title)}</button><span class="muted">${event.time?e(event.time):'Todo el día'} · ${e(event.owner || 'Sin asignar')}</span><span class="task-status-badge">${e(taskStatusLabel(event.status))}</span></div>${doneAction && event.status!=='done'?`<button type="button" class="btn btn-ghost btn-sm complete-action" data-action="${e(doneAction)}" data-id="${e(event.id)}" data-date="${e(event.date)}" aria-label="${financialTaskV2(task)?'Registrar abono':'Completar'}: ${e(event.title)}" ${!allowed?'disabled':''}>${financialTaskV2(task)?'Registrar abono':'✓ Completar'}</button>`:''}</div>`;
}
function renderAgendaDay() {
  const list=qs('#agenda-task-list'),input=qs('#agenda-date');
  if (!list || !input) return;
  const date=input.value || agendaState.selectedDate || todayISO();
  agendaState.selectedDate=date;input.value=date;
  const events=filterCalendarEventsForSession(buildCalendarEvents(state)).filter(e=>e.date===date);
  const pending=events.filter(e=>e.status!=='done'&&e.status!=='skipped'),done=events.filter(e=>e.status==='done'||e.status==='skipped');
  setSafeHTML(list, (pending.length?pending.map(e=>renderCalendarEventRow(e,'done-agenda-task')).join(''):`<div class="empty-state"><strong>${done.length?'Todo listo por hoy':'Tu día tiene espacio'}</strong><p>${done.length?'Las tareas completadas están abajo.':'Agregá una tarea para organizar este día.'}</p><button class="btn" data-action="new-task-on-date" data-date="${escapeHTML(date)}" ${!canPerform('tasks.create')?'disabled':''}>Nueva tarea</button></div>`)+(done.length?`<details class="completed-group"><summary>Completadas u omitidas · ${done.length}</summary>${done.map(e=>renderCalendarEventRow(e)).join('')}</details>`:''));
}
function refreshV2() {
  if (!qs('#inventory-tabs-v2')) return;
  setInventoryViewV2(inventoryViewV2);
  syncTaskModalFieldsV2();
  for(const id of ['plant-form','pet-form']) {
    const form=qs('#'+id);if(form) form.closest('details').hidden=!canPerform('care.edit');
  }
  qsa('#plant-list button[data-action],#pet-list button[data-action]').forEach(b=>b.disabled=!canPerform(b.dataset.action==='water-plant'?'care.complete':'care.edit'));
  // Restore keyboard focus after row rendering when the control still exists.
  updateSaveStatusV2();
  const count=qs('#shopping-nav-count-v2');if(count)count.textContent=getMainShoppingList().items.filter(i=>!i.done).length;
  renderCareExtrasV2();
  applyTaskHeadingV2();
  qs("#download-backup-v2").hidden = !canPerform("data.importExport");
}
function renderCareExtrasV2() {
  for(const [type,collection] of [['plant',state.plants],['pet',state.pets]]) {
    if (!canPerform('care.view')) continue;
    qsa(`#${type}-list .care-extra-v2`).forEach(x=>x.remove());
    for(const entity of collection) {
      const button=qsa(`#${type}-list [data-action="edit-${type}"]`).find(b=>b.dataset.id===entity.id);
      const row=button?.closest('.list-row');if(!row)continue;
      const meta=row.querySelector('.row-meta'),extra=document.createElement('div');extra.className='care-extra-v2';
      const latest=(entity.careHistory || []).slice(-3).reverse();
      const next=type==='plant' && entity.waterEveryDays ? addDays(entity.lastWatered || todayISO(),Number(entity.waterEveryDays)):'';
      setSafeHTML(extra,(type==='pet' && entity.feedingTimes?.length ? `<span class="stock-badge">Comidas: ${escapeHTML(entity.feedingTimes.join(' · '))}</span>` : '')+(next?`<span class="stock-badge">Próximo riego: ${escapeHTML(friendlyDateV2(next))}</span>`:'')+(latest.length?`<details><summary>Últimos cuidados</summary>${latest.map(h=>`<p>${escapeHTML(h.action)} · ${escapeHTML(friendlyDateV2(h.date))} · ${escapeHTML(getUserName(h.userId))}</p>`).join('')}</details>`:'<span class="muted-small">Todavía no hay cuidados registrados.</span>'));
      meta?.append(extra);
    }
  }
}
function setupV2() {
  // Keep a recoverable encrypted snapshot before this version writes migrated data.
  const old=localStorage.getItem(STORAGE_ENCRYPTED_KEY);
  if(old && !localStorage.getItem('homie-before-v2')) {try {localStorage.setItem('homie-before-v2',old);}catch { /* Existing data remains in its original key. */ }}
  qsa('[data-task-tab]').forEach(button=>button.addEventListener('click',()=>{applyTaskHeadingV2();button.scrollIntoView({block:'nearest',inline:'center',behavior:'smooth'});}));
  qs('#save-now-v2').addEventListener('click',saveNowV2);
  qs('#calendar-today-v2').addEventListener('click',()=>{setAgendaDate(todayISO());setCalendarPanel('day');renderCalendar();renderAgendaDay();});
  qsa('[data-inventory-tab-v2]').forEach(b=>b.addEventListener('click',()=>setInventoryViewV2(b.dataset.inventoryTabV2)));
  qs('#inventory-search-v2').addEventListener('input',renderInventory);
  qs('#inventory-low-v2').addEventListener('change',renderInventory);
  qs('#checkout-form-v2').addEventListener('submit',confirmCheckoutV2);
  qs('#checkout-items-v2').addEventListener('input',event=>{
    const input=event.target;if(!input.dataset.checkoutKey || !checkoutV2)return;
    checkoutV2.items[Number(input.dataset.checkoutIndex)][input.dataset.checkoutKey]=['quantity','estimatedPrice'].includes(input.dataset.checkoutKey)?Number(input.value):input.value;updateCheckoutTotalV2();
  });
  qs('#checkout-cancel-v2').addEventListener('click',()=>{qs('#checkout-modal-v2').classList.add('hidden');checkoutV2=null;syncModalV2();});
  qsa('#task-all-day,#task-detail-all-day,#task-frequency,#task-detail-frequency,#task-edit-scope-v2').forEach(x=>x.addEventListener('change',syncTaskModalFieldsV2));
  document.addEventListener('click',event=>{
    const button=event.target.closest('button');if(!button)return;
    if(button.dataset.v2Task) {openTaskDetailModal(button.dataset.v2Task,button.dataset.date);return;}
    if(button.dataset.v2Open) {
      const tab=button.dataset.v2Open;
      setActiveSection(tab==='finance'?'section-finance':'section-tasks',true);
      if(tab!=='finance')qs(`[data-task-tab="${tab}"]`)?.click();
      if(tab==='inventory')setInventoryViewV2('shopping');
      if(tab==='calendar'){setAgendaDate(todayISO());setCalendarPanel('day');renderCalendar();renderAgendaDay();}
      if(tab==='operativas'){qs('#task-filter-date').value='overdue';renderTasks();}
      return;
    }
    if(button.dataset.v2Reveal) {revealFormV2(button.dataset.v2Reveal);return;}
    if(button.id==='task-detail-close-btn') {event.stopImmediatePropagation();event.preventDefault();closeModalV2(qs('#task-detail-modal'));return;}
    if(['shopping-apply-expense','shopping-update-inventory'].includes(button.id)) {event.stopImmediatePropagation();event.preventDefault();openCheckoutV2(button.id==='shopping-apply-expense');return;}
    if(button.dataset.action==='to-shopping') {event.stopImmediatePropagation();event.preventDefault();const item=state.inventory.find(i=>i.id===button.dataset.id);if(item)addInventoryToShoppingV2(item);return;}
    const action=button.dataset.action || '';
    if(action.startsWith('delete-') || button.id==='task-detail-delete-btn' || button.id==='shopping-clear') {
      const text=button.id==='task-detail-delete-btn' ? button.textContent : 'Eliminar este registro';
      if(!window.confirm(`${text}. ¿Querés continuar? Esta acción no se puede deshacer desde esta pantalla.`)) {event.stopImmediatePropagation();event.preventDefault();return;}
    }
    const formMap={'edit-inventory':'#inventory-form','edit-plant':'#plant-form','edit-pet':'#pet-form','edit-project':'#project-form','edit-responsibility-template':'#responsibility-template-form','edit-service':'#service-form'};
    if(formMap[action]) queueMicrotask(()=>revealFormV2(formMap[action]));
    if(action==='empty-focus') {
      event.stopImmediatePropagation();event.preventDefault();
      if(button.dataset.target==='#note-form')activateNotesView('create');
      if(button.dataset.target==='#task-open-create-btn')openTaskCreatePanel(todayISO());
      else revealFormV2(button.dataset.target);
    }
  },true);
  document.addEventListener('submit',event=>{
    const form=event.target;
    if(form.id==='pet-form') { try {parseFeedingTimesV2(qs('#pet-feeding-times-v2').value);} catch(error) {event.preventDefault();event.stopImmediatePropagation();showToast(error.message,'error');return;} }
    if(form.id==='shopping-form' && !(Number(qs('#shopping-quantity').value)>0)) {event.preventDefault();event.stopImmediatePropagation();showToast('La cantidad debe ser mayor que cero.','error');return;}
    if(form.id==='inventory-form' && ['quantity','min','reserve','last-price'].some(key=>Number(qs('#inventory-'+key)?.value)<0)) {event.preventDefault();event.stopImmediatePropagation();showToast('Las cantidades y precios no pueden ser negativos.','error');return;}
  },true);
  document.addEventListener('reset',event=>{
    const form=event.target;
    queueMicrotask(()=>{
      if(form.id==='shopping-form')qs('#shopping-quantity').value='1';
      if(form.closest('details.form-disclosure'))form.closest('details.form-disclosure').open=false;
    });
  });
  document.addEventListener('keydown',event=>{
    if(!activeModalV2)return;
    if(event.key==='Escape') {event.preventDefault();closeModalV2(activeModalV2);return;}
    if(event.key==='Tab') {
      const controls=visibleFocusablesV2(activeModalV2),first=controls[0],last=controls.at(-1);
      if(!first) {event.preventDefault();activeModalV2.focus();return;}
      if(event.shiftKey && (document.activeElement===first || !activeModalV2.contains(document.activeElement))) {event.preventDefault();last.focus();}
      else if(!event.shiftKey && (document.activeElement===last || !activeModalV2.contains(document.activeElement))) {event.preventDefault();first.focus();}
    }
  },true);
  const observer=new MutationObserver(syncModalV2);
  qsa('.modal-overlay').forEach(el=>observer.observe(el,{attributes:true,attributeFilter:['class']}));
  window.addEventListener('beforeunload',event=>{
    if(securityState.unlocked && JSON.stringify(state)!==persistedSnapshotV2) {event.preventDefault();event.returnValue='';}
  });
  qs('#undo-button-v2').addEventListener('click',()=>{
    if(undoV2?.type==='task') {const task=state.tasks.find(t=>t.id===undoV2.taskId);if(task && canCompleteTaskV2(task)) {setTaskStatus(task,undoV2.previous.status,undoV2.date);
      const source=task.source || {};
      const collection=source.domain==='plants'?'plants':source.domain==='pets'?'pets':null;
      if(collection) { const entity=state[collection].find(x=>x.id===source.refId);const old=undoV2.previous[collection].find(x=>x.id===source.refId);if(entity && old) { entity.careHistory=(entity.careHistory || []).filter(h=>h.id!==undoV2.careId); if(collection==='plants' && entity.lastWatered===undoV2.date && !entity.careHistory.some(h=>h.date>=undoV2.date && !(old.careHistory || []).some(x=>x.id===h.id)))entity.lastWatered=old.lastWatered; } }
      renderAll();}}
    undoV2=null;qs('#undo-v2').hidden=true;
  });
  qs('#undo-dismiss-v2').addEventListener('click',()=>qs('#undo-v2').hidden=true);
  qs('#download-backup-v2').addEventListener('click',()=>{
    if(!canPerform('data.importExport'))return;
    const backup=localStorage.getItem('homie-before-v2');
    if(!backup){showToast('No hay un archivo anterior guardado en este navegador.','error');return;}
    const url=URL.createObjectURL(new Blob([backup],{type:'application/json'}));const a=document.createElement('a');a.href=url;a.download='Homie-respaldo-antes-v2.json';a.click();URL.revokeObjectURL(url);
  });
  syncModalV2();
}

function applyTaskHeadingV2() {
  const titles={calendar:"Tu agenda",operativas:"Tareas",projects:"Proyectos",responsibilities:"Responsabilidades",plants:"Plantas y mascotas",inventory:"Compras e inventario"};
  const heading=qs('#section-tasks > .section-heading h1');
  if(heading)heading.textContent=titles[activeTasksView] || "Tareas y cuidados";
}
function recoverTaskSourceV2(task, sharedExpenses) {
  const source={...(task.source || {})};
  if(source.kind==='sharedExpense' && !source.part) {
    const expense=sharedExpenses.find(x=>x.id===(source.id || source.refId));
    const date=task.due?.date || task.dueDate || isoToDate(task.start);
    if(expense && date) {
      const parts=getSharedExpenseScheduleParts(expense,Number(date.slice(0,4)),Number(date.slice(5,7))-1).filter(p=>p.dueDate===date);
      if(parts.length===1)source.part=parts[0].key;
      if(expense.assigneeRule==='per-roommate' && !source.roommateId)source.roommateId=getTaskAssignees(task)[0] || '';
    }
  }
  return {...task,source};
}
function activeTaskRecordsV2(tasks) {
  const unique=new Map();
  for(const task of tasks) {
    const source=task.source || {};
    // Retain historical records; hide pending future slots replaced by a new feeding schedule.
    if(source.domain==='pets' && source.refType?.startsWith('pet-care') && getTaskDueDate(task)>=todayISO() && isTaskOpen(task)) {
      const pet=state.pets.find(p=>p.id===(source.refId || source.id));
      if(pet) {
        const expected=(pet.feedingTimes || []).length ? pet.feedingTimes.map(t=>`pet-care-${t}`) : ['pet-care'];
        if(!expected.includes(source.refType))continue;
      }
    }
    const generated=source.domain || ['routine','responsibility'].includes(source.kind);
    const ref=source.refId || source.id;
    // Keep all stored records and links; coalesce only the display of an identical generated occurrence.
    const key=generated && ref ? JSON.stringify([source.domain || '',source.refType || source.kind,ref,getTaskDueDate(task),getTaskDueTime(task),source.part || '',source.roommateId || '',[...getTaskAssignees(task)].sort()]) : task.id;
    const previous=unique.get(key);
    if(!previous || (!isTaskDone(previous) && isTaskDone(task)))unique.set(key,task);
  }
  return [...unique.values()];
}
function visibleUpcomingTasksV2() {
  const today=todayISO();
  return activeTaskRecordsV2(state.tasks).filter(canViewTaskV2).flatMap(task=>{
    if(!task.recurrence?.enabled)return [task];
    return expandRecurrence(task,today,addDays(today,7)).map(i=>taskForOccurrenceV2(task,i.date));
  });
}
function renderDashboard() {
  const tasks=visibleUpcomingTasksV2(),today=todayISO();
  qs('#summary-roommates').textContent=getVisibleProfilesForSession().length;
  qs('#summary-tasks').textContent=tasks.filter(t=>getTaskDueDate(t)===today && isTaskOpen(t)).length;
  qs('#summary-inventory').textContent=canPerform('inventory.view') ? state.inventory.length : '—';
  qs('#summary-living').textContent=canPerform('care.view') ? state.plants.length+state.pets.length : '—';
  renderNotifications();renderDashboardHighlights();renderDashboardNotesPreview();
}
function renderNotifications() {
  const tasks=visibleUpcomingTasksV2().filter(isTaskOpen),today=todayISO();
  const counts=[['calendar','📅','Para hoy',tasks.filter(t=>getTaskDueDate(t)===today).length],['operativas','⏳','Atrasadas',tasks.filter(t=>getTaskDueDate(t)<today).length]];
  if(canPerform('inventory.view'))counts.push(['inventory','🛒','Por comprar',getMainShoppingList().items.filter(i=>!i.done).length]);
  if(canPerform('finance.view'))counts.push(['finance','💳','Pagos próximos',tasks.filter(t=>t.source?.domain==='finance'&&getTaskDueDate(t)>=today&&getTaskDueDate(t)<=addDays(today,7)).length]);
  setSafeHTML(qs('#dashboard-notifications'),counts.map(([tab,icon,label,count])=>`<button type="button" class="notification-item square" data-v2-open="${tab}"><span aria-hidden="true">${icon}</span><strong>${count}</strong><span>${label}</span></button>`).join(''));
}
function renderDashboardHighlights() {
  const pending=visibleUpcomingTasksV2().filter(isTaskOpen).filter(t=>getTaskDueDate(t)<=addDays(todayISO(),7)).sort((a,b)=>getTaskDueDate(a).localeCompare(getTaskDueDate(b))).slice(0,4);
  const e=escapeHTML;
  setSafeHTML(qs('#dashboard-next-previews'),`<h4 class="today-list-title">Tus próximos pasos</h4>`+(pending.length?pending.map(t=>`<div class="home-next-row"><div><button type="button" class="task-title-button" data-v2-task="${e(t.id)}" data-date="${e(t.occurrenceDate || getTaskDueDate(t))}">${e(t.title)}</button><span class="muted-small">${e(friendlyDateV2(getTaskDueDate(t)))} · ${e(getTaskAssignees(t).map(getUserName).join(', ') || 'Sin asignar')}</span></div><button type="button" class="btn btn-ghost btn-sm" data-v2-task="${e(t.id)}" data-date="${e(t.occurrenceDate || getTaskDueDate(t))}">Ver detalle</button></div>`).join(''):'<div class="empty-state"><strong>Todo al día</strong><p>Podés revisar la agenda o preparar tu próxima compra.</p></div>'));
}
function parseFeedingTimesV2(value) {
  const values=String(value || '').split(',').map(t=>t.trim()).filter(Boolean);
  if(values.some(t=>!/^([01]?\d|2[0-3]):[0-5]\d$/.test(t)))throw Error('Usá horarios como 07:00, 18:30.');
  return [...new Set(values.map(t=>t.padStart(5,'0')))].sort();
}
function ensureLivingTasksForToday() {
  const today=todayISO(),ownerId=getDefaultOwnerId();
  for(const plant of state.plants) {
    const interval=Number(plant.waterEveryDays || 0);if(interval<=0)continue;
    const next=addDays(plant.lastWatered || addDays(today,-interval),interval);
    if(next<=addDays(today,7))upsertDerivedTask({title:`Regar ${plant.name}`,notes:`Riego cada ${interval} días${plant.location?' · '+plant.location:''}.`,dueDate:next,allDay:true,assignees:ownerId?[ownerId]:[],domain:'plants',refId:plant.id,refType:'plant-care'});
  }
  for(const pet of state.pets) {
    const times=Array.isArray(pet.feedingTimes) ? pet.feedingTimes.filter(t=>/^([01]\d|2[0-3]):[0-5]\d$/.test(t)) : [];
    for(let offset=0;offset<=7;offset++) {
      const date=addDays(today,offset);
      for(const time of times.length?times:[null])upsertDerivedTask({title:`Alimentar ${pet.name}`,notes:pet.feedingInfo || 'Cuidado diario.',dueDate:date,dueTime:time,allDay:!time,assignees:ownerId?[ownerId]:[],domain:'pets',refId:pet.id,refType:time?`pet-care-${time}`:'pet-care'});
    }
    for(const [field,kind,title] of [['vaccineDate','pet-vaccine','Vacuna'],['groomingDate','pet-grooming','Cuidado programado']]) {
      if(pet[field])upsertDerivedTask({title:`${title} de ${pet.name}`,notes:pet.vet ? `Veterinario: ${pet.vet}`:'Cuidado programado.',dueDate:pet[field],allDay:true,assignees:ownerId?[ownerId]:[],domain:'pets',refId:pet.id,refType:kind});
    }
  }
}

function taskSourceLabelV2(task) {
  const source=task.source || {};
  const labels={finance:'Finanzas',inventory:'Compras e inventario',plants:'Plantas',pets:'Mascotas',project:'Proyecto',responsibility:'Responsabilidad',routine:'Rutina'};
  return labels[source.domain || source.kind] || 'Tarea del hogar';
}
