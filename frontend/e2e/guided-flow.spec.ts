import { expect, test, type Page } from "@playwright/test";

import { decisionMeta } from "../app/workspace-types";
import { E2E_PASSWORD, E2E_USERNAME } from "./credentials.mjs";

// Browser tests for the guided flow: real backend, real policy packs,
// production build of the frontend. See playwright.config.ts.

const DPF_QUESTION = "미국 수령 회사가 DPF 인증을 받았나요?";
const UNKNOWN = "잘 모르겠음";

type EvaluateBody = {
  pack_id: string;
  aws_data: Record<string, unknown>;
  policy_data: Record<string, unknown>;
};

type EvaluateResult = {
  final_decision: keyof typeof decisionMeta;
};

type FlowOptions = {
  source: string;
  target: string;
  expectedPack: RegExp;
  // Runs on every question step before the default answers are filled in.
  onStep?: (page: Page) => Promise<void>;
};

type FlowOutcome = {
  body: EvaluateBody;
  result: EvaluateResult;
  dpfQuestionSeen: boolean;
  generatedNoteSeen: boolean;
  textFieldsSeen: string[];
};

async function choose(page: Page, label: string, option: string) {
  await page.getByRole("button", { name: label }).click();
  await page
    .getByRole("listbox", { name: label })
    .getByRole("option", { name: option })
    .first()
    .click();
}

// Fills in whatever the step still needs, as cautiously as possible:
// first option for required drop-downs, "잘 모르겠음" for every yes/no question,
// a placeholder for free-text fields.
async function answerCautiously(page: Page) {
  const selects = page.locator('button[aria-haspopup="listbox"]');
  for (let index = 0; index < (await selects.count()); index += 1) {
    const select = selects.nth(index);
    if (/선택/.test(await select.innerText())) {
      await select.click();
      await page.getByRole("listbox").getByRole("option").nth(1).click();
    }
  }

  const questions = page.getByRole("group");
  for (let index = 0; index < (await questions.count()); index += 1) {
    const question = questions.nth(index);
    const unanswered = (await question.locator('button[aria-pressed="true"]').count()) === 0;
    const unknown = question.getByRole("button", { name: UNKNOWN, exact: true });
    if (unanswered && (await unknown.count())) {
      await unknown.click();
    }
  }

  const textInputs = page.locator('input[type="text"]');
  for (let index = 0; index < (await textInputs.count()); index += 1) {
    const input = textInputs.nth(index);
    if (!(await input.inputValue())) {
      await input.fill("members-db");
    }
  }
}

async function submitLogin(page: Page, username: string, password: string) {
  await page.getByLabel("사용자 이름").fill(username);
  await page.getByLabel("비밀번호").fill(password);
  await page.getByRole("button", { name: "로그인", exact: true }).click();
}

async function logIn(page: Page) {
  // After login the page fetches generated questions for packs without
  // hand-written ones; wait for that so region detection knows every pack.
  const formsLoaded = page.waitForResponse((response) =>
    /\/api\/v1\/packs\/[^/]+\/form$/.test(response.url()),
  );
  await page.goto("/");
  await submitLogin(page, E2E_USERNAME, E2E_PASSWORD);
  await expect(page.getByText("데이터 이전 시나리오 설정")).toBeVisible();
  await formsLoaded;
}

async function runGuidedFlow(page: Page, options: FlowOptions): Promise<FlowOutcome> {
  await logIn(page);

  await choose(page, "출발국/현재 데이터센터 위치", options.source);
  await choose(page, "도착국/대상 리전", options.target);
  await choose(page, "데이터 유형", "Customer profiles");
  await expect(page.getByText(options.expectedPack).first()).toBeVisible();
  await page.getByRole("button", { name: "질문 시작", exact: true }).click();

  let dpfQuestionSeen = false;
  let generatedNoteSeen = false;
  const textFieldsSeen: string[] = [];
  const evaluateButton = page.getByRole("button", { name: "평가 실행", exact: true });

  for (let step = 0; step < 15 && !(await evaluateButton.isVisible()); step += 1) {
    await expect(page.getByRole("button", { name: /^(다음|리뷰 화면으로)$/ })).toBeVisible();
    if (await page.getByRole("group", { name: DPF_QUESTION }).count()) {
      dpfQuestionSeen = true;
    }
    if (await page.getByText("자동 생성 질문").count()) {
      generatedNoteSeen = true;
    }
    for (const label of await page.locator('input[type="text"]').evaluateAll((inputs) =>
      inputs.map((input) => (input as HTMLInputElement).labels?.[0]?.textContent?.trim() ?? ""),
    )) {
      textFieldsSeen.push(label);
    }

    await options.onStep?.(page);
    await answerCautiously(page);
    await page.getByRole("button", { name: /^(다음|리뷰 화면으로)$/ }).click();
  }

  await expect(evaluateButton).toBeVisible();
  const requestPromise = page.waitForRequest(
    (request) => request.url().endsWith("/api/v1/evaluate") && request.method() === "POST",
  );
  const responsePromise = page.waitForResponse(
    (response) => response.url().endsWith("/api/v1/evaluate") && response.request().method() === "POST",
  );
  await evaluateButton.click();
  const body = (await requestPromise).postDataJSON() as EvaluateBody;
  const response = await responsePromise;
  expect(response.ok()).toBe(true);
  const result = (await response.json()) as EvaluateResult;

  // The result card header (title + decision badge) shows the decision the server returned.
  const heading = page.getByRole("heading", { name: /평가 결과$/ }).filter({ hasText: options.expectedPack });
  await expect(heading).toBeVisible();
  await expect(heading.locator("xpath=../..")).toContainText(decisionMeta[result.final_decision].label);

  return { body, result, dpfQuestionSeen, generatedNoteSeen, textFieldsSeen };
}

test("the app asks for a login first and rejects a wrong password", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "로그인" })).toBeVisible();
  await expect(page.getByText("데이터 이전 시나리오 설정")).toHaveCount(0);

  await submitLogin(page, E2E_USERNAME, "wrong-password-123");
  await expect(page.getByText("사용자 이름 또는 비밀번호가 올바르지 않습니다.")).toBeVisible();
  await expect(page.getByLabel("비밀번호")).toHaveValue("");

  await submitLogin(page, E2E_USERNAME, E2E_PASSWORD);
  await expect(page.getByText("데이터 이전 시나리오 설정")).toBeVisible();
  await expect(page.getByText(`${E2E_USERNAME} 로그인됨`)).toBeVisible();
});

test("logging out returns to the login screen and forgets saved answers", async ({ page }) => {
  await logIn(page);
  await choose(page, "데이터 유형", "Customer profiles");
  await expect
    .poll(() => page.evaluate(() => window.localStorage.getItem("border-checker-guided-flow-v2")))
    .not.toBeNull();

  await page.getByRole("button", { name: "로그아웃", exact: true }).click();
  await expect(page.getByRole("heading", { name: "로그인" })).toBeVisible();
  expect(
    await page.evaluate(() => window.localStorage.getItem("border-checker-guided-flow-v2")),
  ).toBeNull();
  // Reloading does not bring the session back.
  await page.reload();
  await expect(page.getByRole("heading", { name: "로그인" })).toBeVisible();
});

test("an expired or revoked token sends the user back to the login screen", async ({ page }) => {
  await logIn(page);
  await page.evaluate(() => {
    const key = "border-checker-session-v1";
    const session = JSON.parse(window.sessionStorage.getItem(key) ?? "{}");
    session.token = "tampered.token";
    window.sessionStorage.setItem(key, JSON.stringify(session));
  });
  // On reload the page loads the pack list with the bad token, the server
  // answers 401, and the app drops the session.
  const rejected = page.waitForResponse(
    (response) => response.url().endsWith("/api/v1/packs") && response.status() === 401,
  );
  await page.reload();
  await rejected;
  await expect(page.getByRole("heading", { name: "로그인" })).toBeVisible();
  expect(
    await page.evaluate(() => window.sessionStorage.getItem("border-checker-session-v1")),
  ).toBeNull();
});

test("the activity log shows the user's own login and evaluation", async ({ page }) => {
  await runGuidedFlow(page, {
    source: "ap-southeast-1",
    target: "us-east-1",
    expectedPack: /Example PDPX/,
  });

  await page.getByRole("button", { name: "내 활동 기록" }).click();
  const panel = page.getByRole("region", { name: "내 활동 기록" });
  await expect(panel.getByText("평가 실행").first()).toBeVisible();
  await expect(panel.getByText(/example_pdpx · 승인 불가/).first()).toBeVisible();
  await expect(panel.getByText("로그인").first()).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(panel).toHaveCount(0);
});

function answer(body: EvaluateBody, key: string) {
  return key in body.policy_data ? body.policy_data[key] : body.aws_data[key];
}

test("a pack added only as JSON gets generated questions and a result", async ({ page }) => {
  const outcome = await runGuidedFlow(page, {
    source: "ap-southeast-1",
    target: "us-east-1",
    expectedPack: /Example PDPX/,
  });

  expect(outcome.generatedNoteSeen).toBe(true);
  expect(outcome.textFieldsSeen).toContain("데이터셋 이름");
  expect(outcome.body.pack_id).toBe("example_pdpx");
  expect(answer(outcome.body, "dataset_name")).toBe("members-db");
  // Transfer to the US with no confirmed basis.
  expect(outcome.result.final_decision).toBe("deny");
});

test("GDPR transfer to the US asks about DPF and sends the answer", async ({ page }) => {
  const outcome = await runGuidedFlow(page, {
    source: "eu-central-1",
    target: "us-east-1",
    expectedPack: /EU GDPR/,
    onStep: async (stepPage) => {
      const dpf = stepPage.getByRole("group", { name: DPF_QUESTION });
      if (await dpf.count()) {
        await dpf.getByRole("button", { name: "예", exact: true }).click();
      }
    },
  });

  expect(outcome.dpfQuestionSeen).toBe(true);
  expect(outcome.body.pack_id).toBe("gdpr");
  expect(answer(outcome.body, "recipient_us_dpf_certified")).toBe(true);
});

test("GDPR answered with '잘 모르겠음' everywhere is never allowed", async ({ page }) => {
  const outcome = await runGuidedFlow(page, {
    source: "eu-central-1",
    target: "us-east-1",
    expectedPack: /EU GDPR/,
  });

  expect(answer(outcome.body, "recipient_us_dpf_certified")).toBeNull();
  expect(["deny", "manual_review"]).toContain(outcome.result.final_decision);
});

test("GDPR transfer inside the EU does not ask about DPF", async ({ page }) => {
  const outcome = await runGuidedFlow(page, {
    source: "eu-central-1",
    target: "eu-west-1",
    expectedPack: /EU GDPR/,
  });

  expect(outcome.dpfQuestionSeen).toBe(false);
  expect(answer(outcome.body, "recipient_us_dpf_certified")).toBeNull();
});
