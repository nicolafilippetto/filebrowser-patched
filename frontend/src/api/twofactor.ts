import { fetchJSON, fetchURL } from "./utils";

const url = (id: number) => `/api/users/${id}/2fa`;

const body = (data: object) => JSON.stringify(data);

export async function getAll() {
  return fetchJSON<Record<number, TwoFactorStatus>>("/api/users/2fa", {});
}

export async function get(id: number) {
  return fetchJSON<TwoFactorStatus>(url(id), {});
}

export async function begin(id: number, currentPassword: string, code = "") {
  return fetchJSON<TwoFactorSetup>(url(id), {
    method: "POST",
    body: body({ current_password: currentPassword, code }),
  });
}

export async function confirm(id: number, code: string) {
  const res = await fetchJSON<{ recoveryCodes: string[] }>(
    `${url(id)}/confirm`,
    { method: "POST", body: body({ code }) }
  );
  return res.recoveryCodes;
}

export async function remove(id: number, currentPassword: string, code = "") {
  await fetchURL(url(id), {
    method: "DELETE",
    body: body({ current_password: currentPassword, code }),
  });
}

export async function require(
  id: number,
  required: boolean,
  currentPassword: string
) {
  await fetchURL(url(id), {
    method: "PUT",
    body: body({ current_password: currentPassword, required }),
  });
}
