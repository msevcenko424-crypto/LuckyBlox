"use strict";

const AVATARS = ["🍀","😀","😎","🐱","🐼","🐸","🦊","🐧","🤖","👾","⭐","🚀"];
let csrfToken = "";
let currentUser = null;
let selectedAvatar = "🍀";
let authMode = "login";

const $ = (id) => document.getElementById(id);

async function api(url, options = {}) {
  const method = (options.method || "GET").toUpperCase();
  const headers = { ...(options.headers || {}) };
  if (options.body && typeof options.body !== "string") {
    headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(options.body);
  }
  if (["POST","PUT","PATCH","DELETE"].includes(method)) {
    headers["X-CSRF-Token"] = csrfToken;
  }
  const response = await fetch(url, { ...options, method, headers, credentials: "same-origin" });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || "Произошла ошибка.");
  if (data.csrfToken) csrfToken = data.csrfToken;
  return data;
}

function showMessage(element, message, success = false) {
  element.textContent = message;
  element.classList.toggle("success", success);
}

function openModal(mode) {
  authMode = mode;
  $("auth-title").textContent = mode === "register" ? "Создать аккаунт" : "Войти в LuckyBlox";
  $("auth-subtitle").textContent = mode === "register"
    ? "Присоединяйся к сообществу LuckyBlox."
    : "Рады видеть тебя снова!";
  $("auth-submit").textContent = mode === "register" ? "Зарегистрироваться" : "Войти";
  $("auth-password").autocomplete = mode === "register" ? "new-password" : "current-password";
  $("auth-password").value = "";
  showMessage($("auth-message"), "");
  $("switch-auth").innerHTML = mode === "register"
    ? 'Уже есть аккаунт? <button type="button" id="switch-mode">Войти</button>'
    : 'Нет аккаунта? <button type="button" id="switch-mode">Зарегистрироваться</button>';
  $("auth-modal").classList.add("open");
  $("auth-modal").setAttribute("aria-hidden", "false");
  $("auth-username").focus();
  $("switch-mode").addEventListener("click", () => openModal(mode === "register" ? "login" : "register"));
}
function closeModal() {
  $("auth-modal").classList.remove("open");
  $("auth-modal").setAttribute("aria-hidden", "true");
}

function renderAccount() {
  const area = $("account-area");
  if (!currentUser) {
    area.innerHTML = '<button class="btn btn-light" data-open="login">Войти</button><button class="btn btn-blue" data-open="register">Регистрация</button>';
    $("profile-view").innerHTML = '<div class="avatar large">🍀</div><div class="profile-copy"><h3>Гость LuckyBlox</h3><p>Войди или зарегистрируйся, чтобы создать свой профиль.</p></div><button class="btn btn-blue" data-open="register">Создать аккаунт</button>';
    $("settings").classList.add("hidden");
    $("admin-section").classList.add("hidden");
  } else {
    area.innerHTML = `<div class="account-chip"><span class="avatar">${escapeHtml(currentUser.avatar)}</span><span>${escapeHtml(currentUser.displayName)}</span></div><button class="btn btn-light" id="logout-btn">Выйти</button>`;
    $("logout-btn").addEventListener("click", logout);
    $("profile-view").innerHTML = `<div class="avatar large">${escapeHtml(currentUser.avatar)}</div><div class="profile-copy"><h3>${escapeHtml(currentUser.displayName)}</h3><p>@${escapeHtml(currentUser.username)} · ${currentUser.role === "admin" ? "Администратор" : "Участник LuckyBlox"}</p><p>${escapeHtml(currentUser.bio || "Пока ничего не рассказано.")}</p></div><button class="btn btn-light" id="edit-profile">Настроить профиль</button>`;
    $("edit-profile").addEventListener("click", () => {
      $("display-name").value = currentUser.displayName;
      $("bio").value = currentUser.bio || "";
      selectedAvatar = currentUser.avatar;
      renderAvatarPicker();
      $("settings").classList.remove("hidden");
      $("settings").scrollIntoView({ behavior: "smooth", block: "start" });
    });
    if (currentUser.role === "admin") {
      $("admin-section").classList.remove("hidden");
      loadAdminUsers();
    } else {
      $("admin-section").classList.add("hidden");
    }
  }
}

function renderAvatarPicker() {
  $("avatar-picker").innerHTML = AVATARS.map(avatar =>
    `<button type="button" class="avatar-option ${avatar === selectedAvatar ? "selected" : ""}" data-avatar="${avatar}" aria-label="Аватар ${avatar}">${avatar}</button>`
  ).join("");
  $("avatar-picker").querySelectorAll("[data-avatar]").forEach(button => {
    button.addEventListener("click", () => {
      selectedAvatar = button.dataset.avatar;
      renderAvatarPicker();
    });
  });
}

async function loadAdminUsers() {
  const container = $("admin-users");
  container.innerHTML = '<p class="muted">Загрузка пользователей...</p>';
  try {
    const data = await api("/api/admin/users");
    if (!data.users.length) {
      container.innerHTML = '<p class="muted">Пользователей пока нет.</p>';
      return;
    }
    container.innerHTML = data.users.map(user => `
      <div class="user-row">
        <div class="avatar">${user.role === "admin" ? "🛡️" : "👤"}</div>
        <div class="user-details"><strong>${escapeHtml(user.display_name)} <span class="muted">@${escapeHtml(user.username)}</span></strong><small>ID: ${user.id} · ${new Date(user.created_at + "Z").toLocaleDateString()}</small></div>
        <span class="user-status ${user.banned ? "banned" : ""}">${user.banned ? "Заблокирован" : user.role === "admin" ? "Администратор" : "Активен"}</span>
        ${user.role !== "admin" ? `<button class="small-btn ${user.banned ? "" : "danger"}" data-ban-id="${user.id}" data-banned="${user.banned ? "1" : "0"}">${user.banned ? "Разблокировать" : "Заблокировать"}</button>` : ""}
      </div>`).join("");
    container.querySelectorAll("[data-ban-id]").forEach(button => {
      button.addEventListener("click", async () => {
        const id = button.dataset.banId;
        const banned = button.dataset.banned !== "1";
        try {
          await api(`/api/admin/users/${id}/ban`, { method: "PATCH", body: { banned } });
          showMessage($("admin-message"), banned ? "Аккаунт заблокирован." : "Аккаунт разблокирован.", true);
          loadAdminUsers();
        } catch (error) { showMessage($("admin-message"), error.message); }
      });
    });
  } catch (error) {
    container.innerHTML = `<p class="form-message">${escapeHtml(error.message)}</p>`;
  }
}

async function logout() {
  try {
    await api("/api/auth/logout", { method: "POST" });
    currentUser = null;
    await refreshCsrf();
    renderAccount();
  } catch (error) { alert(error.message); }
}

async function refreshCsrf() {
  const data = await api("/api/csrf");
  csrfToken = data.token;
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, char => ({
    "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"
  })[char]);
}

document.addEventListener("click", event => {
  const trigger = event.target.closest("[data-open]");
  if (trigger) openModal(trigger.dataset.open);
});
$("modal-close").addEventListener("click", closeModal);
$("auth-modal").addEventListener("click", event => {
  if (event.target === $("auth-modal")) closeModal();
});
document.addEventListener("keydown", event => {
  if (event.key === "Escape") closeModal();
});

$("auth-form").addEventListener("submit", async event => {
  event.preventDefault();
  const button = $("auth-submit");
  button.disabled = true;
  showMessage($("auth-message"), "Подождите...");
  try {
    const data = await api(`/api/auth/${authMode}`, {
      method: "POST",
      body: { username: $("auth-username").value.trim(), password: $("auth-password").value }
    });
    currentUser = data.user;
    renderAccount();
    closeModal();
    $("auth-form").reset();
  } catch (error) {
    showMessage($("auth-message"), error.message);
  } finally {
    button.disabled = false;
  }
});

$("profile-form").addEventListener("submit", async event => {
  event.preventDefault();
  try {
    const data = await api("/api/profile", {
      method: "PATCH",
      body: {
        displayName: $("display-name").value.trim(),
        bio: $("bio").value.trim(),
        avatar: selectedAvatar
      }
    });
    currentUser = data.user;
    showMessage($("profile-message"), "Профиль сохранён!", true);
    renderAccount();
    $("settings").classList.remove("hidden");
  } catch (error) {
    showMessage($("profile-message"), error.message);
  }
});
$("refresh-users").addEventListener("click", loadAdminUsers);

async function init() {
  try {
    await refreshCsrf();
    const data = await api("/api/me");
    currentUser = data.user;
    renderAccount();
  } catch (error) {
    console.error(error);
  }
}
init();
