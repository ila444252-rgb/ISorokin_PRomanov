'use strict';

const element = id => document.getElementById(id);
const navButtons = [...document.querySelectorAll('[data-view]')];
const alertNames = {fire: 'Пожар', terror: 'Угроза нападения', drone: 'Опасность БПЛА'};
const roleNames = {student: 'Ученик', teacher: 'Учитель', dispatcher: 'Диспетчер'};
const statusNames = {
    pending: 'Сбор сигналов',
    ready: 'Можно подтвердить',
    confirmed: 'Подтверждена',
    closed: 'Закрыта',
    expired: 'Отклонена',
};
const actions = {
    confirm: {label: 'Подтвердить', description: 'Оповещение получат ученики в зоне тревоги и ученики школы без свежих координат.'},
    close: {label: 'Закрыть', description: 'Тревога будет снята и появится в журнале.'},
    dismiss: {label: 'Отклонить', description: 'Сигналы сохранятся в журнале. Оповещение не отправится.'},
};
const dateFormat = new Intl.DateTimeFormat('ru-RU', {dateStyle: 'short', timeStyle: 'short'});
const refreshDelay = 2000;
const dialog = element('confirm-dialog');

let session = null;
let view = 'overview';
let viewRequest = null;
let refreshTimer = null;
let autoRefresh = true;
let current = [];
let members = null;
let auditPage = 1;
let historyPage = 1;
let historyHasNext = false;
let pendingAction = null;
let performingAction = false;
let isConnected = false;
let alertSignature = '';
let overview = null;
let leaflet = null;
let mapLayer = null;
let mapBounds = null;
let mapSignature = '';
let markers = new Map();

function make(tag, text = '', className = '') {
    const node = document.createElement(tag);
    node.textContent = text;
    node.className = className;
    return node;
}

function message(id, text = '') {
    const target = element(id);
    if (target.textContent !== text) target.textContent = text;
    target.hidden = !text;
}

function date(timestamp) {
    return timestamp == null ? '—' : dateFormat.format(timestamp * 1000);
}

async function request(path, token, {signal, data} = {}) {
    let response;
    try {
        const timeout = AbortSignal.timeout(8000);
        response = await fetch(path, {
            headers: {
                Authorization: `Bearer ${token}`,
                ...(data ? {'Content-Type': 'application/json'} : {}),
            },
            method: data ? 'POST' : 'GET',
            body: data ? JSON.stringify(data) : undefined,
            cache: 'no-store',
            signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
        });
    } catch (error) {
        if (signal?.aborted) throw error;
        throw new Error('Сервер не ответил. Проверьте соединение и повторите запрос.');
    }
    const payload = await response.json().catch(() => null);
    if (!response.ok || !payload || payload.status === 'error') {
        const error = new Error(payload?.message || 'Сервер вернул ошибку. Повторите запрос.');
        error.status = response.status;
        throw error;
    }
    return payload;
}

function setConnection(state, text) {
    const target = element('connection');
    target.dataset.state = state;
    target.textContent = text;
    isConnected = state === 'live';
    updateActionButtons();
}

function markUpdated() {
    setConnection('live', 'Сервер на связи');
    element('last-update').textContent = 'Обновлено в ' + new Date().toLocaleTimeString('ru-RU');
}

function stopPolling() {
    clearTimeout(refreshTimer);
    refreshTimer = null;
}

function schedulePolling() {
    stopPolling();
    if (session && view === 'overview' && autoRefresh && !performingAction) {
        refreshTimer = setTimeout(loadView, refreshDelay);
    }
}

function showView(next, {load = true, focus = true} = {}) {
    stopPolling();
    viewRequest?.abort();
    viewRequest = null;
    if (view !== next) {
        message('action-result');
        message('action-error');
    }
    view = next;
    for (const button of navButtons) {
        const active = button.dataset.view === view;
        element(button.dataset.view).hidden = !active;
        if (active) {
            button.setAttribute('aria-current', 'page');
            element('page-title').textContent = button.textContent;
        } else {
            button.removeAttribute('aria-current');
        }
    }
    element('refresh-toggle').hidden = view !== 'overview';
    element('refresh-toggle').setAttribute('aria-pressed', String(autoRefresh));
    element('refresh').disabled = performingAction;
    if (focus) element('page-title').focus();
    if (view === 'overview') requestAnimationFrame(() => leaflet?.invalidateSize());
    if (view === 'history') prepareHistory();
    if (view === 'audit') {
        element('audit-rows').replaceChildren();
        element('audit-empty').hidden = true;
        element('audit-page').textContent = '';
        element('audit-prev').disabled = element('audit-next').disabled = true;
    }
    if (view === 'members') {
        members = null;
        renderMembers();
    }
    if (load) {
        message('request-error');
        element('last-update').textContent = '';
        setConnection('loading', 'Обновление данных…');
        loadView();
    }
}

async function loadView() {
    if (!session || performingAction || viewRequest) return;
    stopPolling();
    const account = session;
    const controller = new AbortController();
    viewRequest = controller;
    element('refresh').disabled = true;
    if (view === 'history') updateHistoryButtons();
    const options = {signal: controller.signal};
    const path = {overview: '/alerts', history: `/alerts/history?page=${historyPage}`, members: '/students', audit: '/audit?page=' + auditPage}[view];
    try {
        const payload = await request(path, account.token, options);
        if (viewRequest !== controller) return;
        message('request-error');
        markUpdated();
        if (view === 'overview') renderOverview(payload);
        if (view === 'history') renderHistory(payload);
        if (view === 'audit') renderAudit(payload);
        if (view === 'members') {
            members = Object.entries(payload).map(([id, member]) => ({...member, id}));
            renderMembers();
        }
    } catch (error) {
        if (viewRequest !== controller) return;
        if (error.status === 401 || error.status === 403) {
            logout('Сеанс завершён. Введите действующий токен диспетчера.');
            return;
        }
        setConnection('error', 'Данные не обновлены');
        message('request-error', error.message);
        if (view === 'history' && element('history-table').hidden) message('history-empty');
        if (view === 'members' && members === null) message('members-empty');
    } finally {
        if (viewRequest === controller) {
            viewRequest = null;
            element('refresh').disabled = false;
            if (view === 'history') updateHistoryButtons();
            schedulePolling();
        }
    }
}

function ready(alert) {
    return alert.alert_status === 'pending' && (alert.can_confirm ?? alert.confirmed);
}

function statusTag(alert) {
    const status = ready(alert) ? 'ready' : alert.alert_status;
    const tag = make('span', statusNames[status] || status, 'tag');
    tag.dataset.status = status;
    return tag;
}

function renderOverview(data) {
    overview = data;
    element('school-name').textContent = data.school_name;
    element('dispatcher-name').textContent = data.dispatcher_name;
    element('map-radius').textContent = `Радиус оповещения ${data.radius_meters} м`;
    current = Object.values(data.result).sort((a, b) => {
        const priority = item => item.alert_status === 'confirmed' ? 2 : Number(ready(item));
        return priority(b) - priority(a) || b.created_at - a.created_at;
    });
    element('active-count').textContent = current.length;
    element('ready-count').textContent = current.filter(ready).length;
    element('confirmed-count').textContent = current.filter(alert => alert.alert_status === 'confirmed').length;

    const signature = JSON.stringify([current, data.signal_threshold]);
    if (signature !== alertSignature) {
        alertSignature = signature;
        const focused = document.activeElement;
        const focusId = focused.closest('.alert-card')?.dataset.id;
        const focusAction = focused.dataset.action;
        const cards = current.map(alertCard);
        element('alerts').replaceChildren(...(cards.length ? cards : [make('p', 'Активных тревог нет.', 'empty')]));
        if (focusId) {
            const card = cards.find(item => item.dataset.id === focusId);
            const button = [...(card?.querySelectorAll('button') || [])].find(item => item.dataset.action === focusAction);
            (button || card?.querySelector('button') || element('page-title')).focus({preventScroll: true});
        }
    }
    renderMap();
    updateActionButtons();
}

function alertCard(alert) {
    const card = make('article', '', 'alert-card');
    card.dataset.id = alert.alert_id;
    card.dataset.status = alert.alert_status;
    const title = make('header');
    title.append(make('h3', alertNames[alert.alert_type]), statusTag(alert));
    const meta = make('p', '', 'alert-meta');
    meta.append(make('span', `Сигналы: ${alert.count}`), make('span', `Баллы: ${alert.score} / ${overview.signal_threshold}`));
    const {lat, lon, source} = alert.location;
    const origin = source === 'phone' ? 'Координаты телефона' : 'Координаты школы';
    const coordinates = make('p', `${origin} · ${lat.toFixed(5)}, ${lon.toFixed(5)}`, 'alert-footnote');
    card.append(title, meta, make('p', `Создана ${date(alert.created_at)}`, 'alert-footnote'), coordinates);
    if (alert.alert_status === 'confirmed') {
        card.append(make('p', `Получатели: ${alert.recipient_count}`, 'alert-meta'));
    }

    const controls = make('div', '', 'alert-actions');
    const buttons = alert.alert_status === 'confirmed' ? ['close'] : ['confirm', 'dismiss'];
    for (const action of buttons) {
        const button = make('button', actions[action].label, 'button compact' + (action === 'confirm' ? ' danger' : ''));
        button.type = 'button';
        button.dataset.action = action;
        button.dataset.allowed = String(action !== 'confirm' || ready(alert));
        button.addEventListener('click', () => openAction(action, alert));
        controls.append(button);
    }
    const show = make('button', 'На карте', 'button compact');
    show.type = 'button';
    show.classList.add('show-marker');
    show.addEventListener('click', () => {
        const marker = markers.get(alert.alert_id);
        if (!marker) return;
        element('map').scrollIntoView({block: 'nearest'});
        leaflet.setView(marker.getLatLng(), Math.max(leaflet.getZoom(), 15));
        marker.openPopup();
        marker.getElement()?.focus({preventScroll: true});
    });
    controls.append(show);
    card.append(controls);
    return card;
}

function updateActionButtons() {
    for (const button of element('alerts').querySelectorAll('[data-action]')) {
        button.disabled = button.dataset.allowed !== 'true' || performingAction || !isConnected;
    }
    for (const button of element('alerts').querySelectorAll('.show-marker')) button.hidden = !leaflet;
}

function renderMap() {
    if (!window.L) {
        element('map').hidden = true;
        element('fit-map').hidden = true;
        message('map-error', 'Карта не загрузилась. Координаты доступны в карточках тревог.');
        return;
    }
    const L = window.L;
    if (!leaflet) {
        const {lat, lon} = overview.school_location;
        element('map').hidden = false;
        element('fit-map').hidden = false;
        message('map-error');
        leaflet = L.map('map', {scrollWheelZoom: false}).setView([lat, lon], 15);
        const tiles = L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', {
            attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a>',
            maxZoom: 19,
        }).addTo(leaflet);
        tiles.on('loading', () => message('map-error'));
        tiles.on('tileerror', () => {
            message('map-error', 'Подложка карты недоступна. Отметки и координаты тревог остаются доступны.');
        });
        mapLayer = L.layerGroup().addTo(leaflet);
    }

    const points = current.map(({alert_id, alert_type, location}) => ({alert_id, alert_type, location}));
    const signature = JSON.stringify([overview.school_location, overview.school_name, overview.radius_meters, points]);
    if (signature === mapSignature) return;
    const initial = !mapSignature;
    const firstAlert = markers.size === 0 && points.length > 0;
    mapSignature = signature;
    const school = [overview.school_location.lat, overview.school_location.lon];
    mapBounds = L.latLngBounds([school]);
    markers.clear();
    mapLayer.clearLayers();
    const schoolIcon = L.divIcon({className: 'map-pin', html: 'Ш', iconSize: [27, 27]});
    L.marker(school, {icon: schoolIcon, title: overview.school_name, zIndexOffset: -200})
        .bindPopup(make('span', overview.school_name)).addTo(mapLayer);

    const alertIcon = L.divIcon({className: 'map-pin alert-pin', html: '!', iconSize: [26, 26]});
    for (const alert of points) {
        const coordinates = [alert.location.lat, alert.location.lon];
        const name = alertNames[alert.alert_type];
        // A single marker can represent several alerts at exactly the same coordinates.
        let marker = [...markers.values()].find(item => item.getLatLng().equals(coordinates, 0));
        if (marker) {
            marker.getPopup().getContent().append(make('div', name));
            marker.setPopupContent(marker.getPopup().getContent());
            marker.getElement()?.setAttribute('aria-label', [...marker.getPopup().getContent().children].map(item => item.textContent).join(', '));
        } else {
            const circle = L.circle(coordinates, {radius: overview.radius_meters, color: '#a22422', fillOpacity: .12, weight: 2, interactive: false});
            circle.addTo(mapLayer);
            mapBounds.extend(circle.getBounds());
            const popup = make('div');
            popup.append(make('div', name));
            marker = L.marker(coordinates, {icon: alertIcon, title: name}).bindPopup(popup).addTo(mapLayer);
            marker.getElement()?.setAttribute('aria-label', name);
        }
        markers.set(alert.alert_id, marker);
    }
    if (initial || firstAlert) fitMap();
}

function fitMap() {
    if (leaflet && mapBounds) leaflet.fitBounds(mapBounds, {padding: [24, 24], maxZoom: 15});
}

function openAction(action, alert) {
    if (!isConnected || performingAction) return;
    pendingAction = {action, alert};
    const item = actions[action];
    element('dialog-title').textContent = `${item.label} тревогу «${alertNames[alert.alert_type]}»?`;
    element('dialog-description').textContent = item.description;
    element('dialog-submit').textContent = item.label;
    dialog.returnValue = 'cancel';
    dialog.showModal();
}

async function applyAction(action, alert) {
    if (!session || performingAction) return;
    const freshAlert = current.find(item => item.alert_id === alert.alert_id);
    if (!isConnected || freshAlert?.alert_status !== alert.alert_status || (action === 'confirm' && !ready(freshAlert))) {
        message('action-error', 'Данные тревоги изменились. Обновите сводку и проверьте её статус.');
        return;
    }
    const account = session;
    performingAction = true;
    stopPolling();
    viewRequest?.abort();
    viewRequest = null;
    element('refresh').disabled = true;
    message('action-result');
    message('action-error');
    message('request-error');
    updateActionButtons();
    try {
        const result = await request(`/${action}`, account.token, {data: {alert_id: alert.alert_id}});
        if (session !== account) return;
        if (action === 'confirm') message('action-result', `Тревога подтверждена. Получатели: ${result.notified.length}.`);
        if (action === 'close') message('action-result', 'Тревога закрыта. Запись доступна в журнале.');
        if (action === 'dismiss') message('action-result', 'Тревога отклонена. Запись доступна в журнале.');
    } catch (error) {
        if (session !== account) return;
        if (error.status === 401 || error.status === 403) {
            logout('Сеанс завершён. Введите действующий токен диспетчера.');
            return;
        }
        message('action-error', error.message);
    } finally {
        if (session === account) {
            performingAction = false;
            setConnection('loading', 'Проверяем статус тревоги…');
            await loadView();
        }
    }
}

function prepareHistory() {
    historyHasNext = false;
    element('history-rows').replaceChildren();
    element('history-table').hidden = true;
    element('history-pages').hidden = historyPage === 1;
    element('history-page').textContent = `Страница ${historyPage}`;
    message('history-empty', 'Загружаем журнал…');
}

function renderHistory(data) {
    historyHasNext = data.has_next;
    const rows = data.alerts.map(alert => {
        const row = make('tr');
        const type = make('td', alertNames[alert.alert_type]);
        type.append(make('small', `Сигналы: ${alert.count}`));
        const status = make('td');
        status.append(statusTag(alert));
        const confirmation = make('td', date(alert.confirmed_at));
        if (alert.confirmed_by_name) confirmation.append(make('small', alert.confirmed_by_name));
        row.append(type, status, make('td', date(alert.created_at)), confirmation,
            make('td', date(alert.finished_at)), make('td', alert.recipient_count));
        return row;
    });
    element('history-rows').replaceChildren(...rows);
    element('history-table').hidden = !rows.length;
    element('history-pages').hidden = !historyHasNext && historyPage === 1;
    element('history-page').textContent = `Страница ${historyPage}`;
    message('history-empty', rows.length ? '' : 'На этой странице нет завершённых тревог.');
}

function updateHistoryButtons() {
    element('history-prev').disabled = !!viewRequest || historyPage === 1;
    element('history-next').disabled = !!viewRequest || !historyHasNext;
}

function changeHistoryPage(delta) {
    if (viewRequest || historyPage + delta < 1 || (delta > 0 && !historyHasNext)) return;
    historyPage += delta;
    prepareHistory();
    loadView();
    updateHistoryButtons();
}

const deviceActions = {
    block: 'Заблокировать', unblock: 'Разблокировать', revoke: 'Отозвать токен', delete: 'Удалить'
};
const eventNames = {
    confirm: 'Подтверждение тревоги', dismiss: 'Отклонение тревоги', close: 'Закрытие тревоги',
    block: 'Блокировка', unblock: 'Разблокировка', revoke: 'Отзыв токена', delete: 'Удаление участника'
};

function renderAudit(data) {
    element('audit-rows').replaceChildren(...data.events.map(event => {
        const row = make('tr');
        const action = event.action === 'trust'
            ? 'Вес доверия ' + event.previous + ' → ' + event.current : eventNames[event.action];
        const actor = make('td', event.actor_name);
        actor.append(make('small', event.actor));
        const target = make('td', event.target_name || event.target);
        if (event.target_name) target.append(make('small', event.target));
        row.append(make('td', date(event.created_at)), actor, make('td', action), target);
        return row;
    }));
    element('audit-empty').hidden = Boolean(data.events.length);
    element('audit-prev').disabled = auditPage === 1;
    element('audit-next').disabled = !data.has_next;
    element('audit-page').textContent = 'Страница ' + auditPage;
}

for (const [direction, delta] of [['prev', -1], ['next', 1]]) {
    element('audit-' + direction).onclick = () => {
        if (viewRequest) return;
        auditPage += delta;
        showView('audit');
    };
}

async function changeDevice(member, action, button) {
    const details = {
        block: 'Доступ можно вернуть. После разблокировки потребуется обновить данные устройства.',
        unblock: 'Прежний токен снова даст доступ.',
        revoke: 'Старый токен перестанет работать навсегда. Для возврата нужен новый ID и приглашение.',
        delete: 'Имя и доступ будут удалены. ID сохранится в истории. Действие необратимо.'
    };
    if (!window.confirm(deviceActions[action] + ' — ' + member.name + ' (' + member.id + ')? ' + details[action])) return;
    const account = session;
    button.disabled = true;
    try {
        await request('/devices', account.token, {data: {action, device_id: member.id}});
        if (account === session && view === 'members') showView('members', {focus: false});
    } catch (error) {
        if (account === session && view === 'members') message('action-error', error.message);
    } finally {
        button.disabled = false;
    }
}

function renderMembers() {
    const query = element('member-search').value.trim().toLocaleLowerCase('ru-RU');
    const role = element('member-role').value;
    const results = (members || []).filter(member => (
        (!role || member.role === role) && member.name.toLocaleLowerCase('ru-RU').includes(query)
    ));
    results.sort((a, b) => a.name.localeCompare(b.name, 'ru'));
    const rows = results.map(member => {
        const row = make('tr');
        row.append(make('td', member.name), make('td', roleNames[member.role]),
            make('td', member.role === 'student' ? member.trust_weight : '—'));
        const device = make('td', {active: 'Активно', block: 'Заблокировано', revoke: 'Токен отозван'}[member.state]);
        device.append(make('small', member.id));
        const cell = make('td');
        if (member.role !== 'dispatcher') {
            const options = member.state === 'revoke' ? ['delete'] :
                [member.state === 'block' ? 'unblock' : 'block', 'revoke', 'delete'];
            for (const action of options) {
                const button = make('button', deviceActions[action], 'button');
                button.onclick = () => changeDevice(member, action, button);
                cell.append(button);
            }
        }
        row.append(device, cell);
        return row;
    });
    element('members-rows').replaceChildren(...rows);
    element('members-table').hidden = !rows.length;
    if (members === null) message('members-empty', 'Загружаем участников…');
    else if (members.length === 0) message('members-empty', 'В школе пока нет зарегистрированных участников.');
    else message('members-empty', rows.length ? '' : 'Участники по этому запросу не найдены.');
}

function logout(error = '') {
    stopPolling();
    viewRequest?.abort();
    viewRequest = null;
    session = null;
    performingAction = false;
    pendingAction = null;
    if (dialog.open) dialog.close();
    leaflet?.remove();
    leaflet = mapLayer = mapBounds = null;
    markers.clear();
    mapSignature = alertSignature = '';
    auditPage = 1;
    element('audit-rows').replaceChildren();
    historyPage = 1;
    current = [];
    members = overview = null;
    autoRefresh = true;
    for (const id of ['alerts', 'history-rows', 'members-rows', 'school-name', 'dispatcher-name', 'last-update']) {
        element(id).replaceChildren();
    }
    for (const id of ['token', 'member-search', 'member-role']) element(id).value = '';
    for (const id of ['action-result', 'action-error', 'request-error', 'map-error']) message(id);
    element('workspace').hidden = true;
    element('login').hidden = false;
    message('login-error', error);
    element('token').focus();
}

element('login-form').addEventListener('submit', async event => {
    event.preventDefault();
    const token = element('token').value.trim();
    if (!token) {
        message('login-error', 'Введите токен диспетчера.');
        return;
    }
    element('login-button').disabled = true;
    message('login-error');
    try {
        const data = await request('/alerts', token);
        session = {token};
        element('token').value = '';
        element('login').hidden = true;
        element('workspace').hidden = false;
        showView('overview', {load: false});
        markUpdated();
        renderOverview(data);
        schedulePolling();
    } catch (error) {
        if (session) logout(error.message);
        else message('login-error', error.message);
    } finally {
        element('login-button').disabled = false;
    }
});

for (const button of navButtons) {
    button.addEventListener('click', () => {
        if (button.dataset.view !== view) showView(button.dataset.view);
    });
}
element('logout').addEventListener('click', () => logout());
element('refresh').addEventListener('click', loadView);
element('refresh-toggle').addEventListener('click', () => {
    autoRefresh = !autoRefresh;
    element('refresh-toggle').setAttribute('aria-pressed', String(autoRefresh));
    if (autoRefresh) loadView();
    else stopPolling();
});
element('fit-map').addEventListener('click', fitMap);
element('history-prev').addEventListener('click', () => changeHistoryPage(-1));
element('history-next').addEventListener('click', () => changeHistoryPage(1));
element('member-search').addEventListener('input', renderMembers);
element('member-role').addEventListener('change', renderMembers);
dialog.addEventListener('close', () => {
    const operation = pendingAction;
    pendingAction = null;
    if (operation && dialog.returnValue === 'apply') applyAction(operation.action, operation.alert);
});
