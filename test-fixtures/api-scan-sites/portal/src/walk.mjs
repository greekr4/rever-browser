export default async function walk({ page, context, load, act, shot, settle, sleep }) {
  const button = (name, on = page) => on.getByRole('button', { name, exact: true });
  const link = (name, on = page) => on.getByRole('link', { name, exact: true });
  // The portal asks with the dialogs of the browser and the person agrees.
  context.on('dialog', (dialog) => dialog.accept());
  const enter = async (password) => {
    await page.getByLabel('아이디', { exact: true }).fill('gaondemo');
    await page.getByLabel('비밀번호', { exact: true }).fill(password);
    await page.keyboard.press('Enter');
  };
  const pickAddress = async (word, address, name) => {
    const opened = page.waitForEvent('popup');
    await button('우편번호 찾기').click();
    const popup = await opened;
    await popup.getByLabel('도로명 또는 건물명').fill(word);
    await popup.keyboard.press('Enter');
    await link(address, popup).waitFor();
    if (name) await shot(name, popup);
    const closed = popup.waitForEvent('close');
    await link(address, popup).click();
    await closed;
  };
  const typePin = async (pin) => {
    await button('키패드 열기').click();
    for (const digit of pin) await button(digit).click();
  };

  await load('/');
  await shot('1-home');
  await act('looks at the other two tabs of the news', async () => {
    await page.getByRole('tab', { name: '고시 공고' }).click();
    await sleep(300);
    await page.getByRole('tab', { name: '채용' }).click();
  });
  await act('opens the menu and picks the notices', async () => {
    await link('알림마당').hover();
    await page.locator('#gnb').getByRole('link', { name: '공지사항' }).click();
  });
  await load('/bbs/noticeList.do');
  await shot('2-notices');
  await act('goes to page 2 and searches', async () => {
    await link('2').click();
    await page.getByText('2 / 4 쪽').waitFor();
    await page.getByRole('textbox', { name: '검색어', exact: true }).fill('모집');
    await page.keyboard.press('Enter');
    await page.getByText('1 / 1 쪽').waitFor();
  });
  await load('/bbs/noticeView.do?nttId=1037');
  await shot('3-notice');
  await act('saves an attachment', async () => {
    const saved = page.waitForEvent('download');
    await page.getByRole('link', { name: /^붙임1/ }).click();
    await saved;
  });
  await load('/bbs/gosiList.do');
  await act('picks a kind and goes back to all of them and on to page 2', async () => {
    await page.getByLabel('구분').selectOption('고시');
    await sleep(300);
    await page.getByLabel('구분').selectOption('');
    await sleep(300);
    await link('2').click();
  });
  await load('/bbs/gosiView.do?gosiNo=525');
  await load('/org/orgChart.do');
  const org = page.frameLocator('#orgFrame');
  await act('opens a bureau and a department', async () => {
    await org.getByRole('button', { name: '행정복지국' }).click();
    await org.getByRole('button', { name: '시민봉사과' }).click();
    await org.getByText('증명서 발급').waitFor();
  });
  await shot('4-organisation');
  await load('/org/orgTreeFrame.do');
  await load('/info/faq.do');

  await load('/minwon/minwonList.do');
  await shot('5-services');
  await act('picks a subject and saves the list for a spreadsheet', async () => {
    await button('교통').click();
    await sleep(300);
    const saved = page.waitForEvent('download');
    await button('엑셀 내려받기').click();
    await saved;
  });
  await load('/minwon/minwonView.do?minwonId=M036');
  await load('/minwon/applyAgree.do?minwonId=M036');
  await act('agrees to the terms', async () => {
    await page.getByLabel('모두 동의합니다').check();
    await button('다음 단계').click();
    await page.getByLabel('신청인').waitFor();
  });
  await act('fills in the form and forgets a digit of the phone number', async () => {
    await page.getByLabel('신청인').fill('한가온');
    await page.getByLabel('휴대전화').fill('010-0000-000');
    await pickAddress('가온로 24', '가온시 달빛동 가온로 24', '7-postal-codes');
    await page.getByLabel('상세 주소').fill('302호');
    await page.getByLabel('신청 내용').fill('집 앞 골목의 가로등이 사흘째 켜지지 않습니다.\n기둥 번호는 24-07입니다.');
    await button('입력 내용 확인').click();
    await page.getByText('휴대전화 번호를 010-0000-0000 형식으로 입력해 주십시오.').waitFor();
  });
  await page.evaluate(() => scrollTo(0, 0));
  await shot('6-apply-form');
  await act('corrects it and submits', async () => {
    await page.getByLabel('휴대전화').fill('010-0000-0000');
    await button('입력 내용 확인').click();
    await button('신청하기').waitFor();
  });
  await act('sends the application', () => button('신청하기').click());
  await load('/minwon/applyResult.do?rceptNo=20261201-000512');
  await load('/cmm/zip/zipPopup.do');

  await load('/login/login.do');
  await act('mistypes the password', async () => {
    await enter('gaon2026');
    await page.getByRole('alert').waitFor();
  });
  await shot('8-login');
  await act('logs in', () => enter('gaon2026!'));
  await load('/mypage/myMinwonList.do');
  await shot('9-my-applications');
  await act('looks at page 2 and at the open ones', async () => {
    await link('2').click();
    await sleep(300);
    await page.getByLabel('상태').selectOption('접수');
    await button('조회').click();
  });
  await act('cancels an application', async () => {
    await link('폐가전 무상 수거 신청').click();
    await button('신청 취소').click();
    await sleep(500);
  });
  await act('leaves the page open for a while', () => sleep(41000));
  await act('presses the button beside the clock', () => button('시간 연장').click());
  await load('/cert/certIssue.do');
  await act('asks for a certificate without a fee', async () => {
    await page.getByLabel('시민 확인서').check();
    await page.getByLabel('사용 용도').selectOption('회사 제출');
    await typePin('482915');
    await shot('11-keypad');
    await button('입력 완료').click();
    await button('발급 신청').click();
    await page.getByText('C20261201-0018').waitFor();
  });
  await shot('10-certificates');
  await act('pays the fee of another one', async () => {
    await button('수수료 납부').click();
    await button('납부하기').click();
    await button('수수료 납부').waitFor({ state: 'detached' });
  });
  await act('prints it', async () => {
    const opened = page.waitForEvent('popup');
    await button('출력').first().click();
    await (await opened).close();
  });
  await load('/cert/certView.do?issueNo=C20261201-0018');
  await shot('12-certificate');
  await load('/mypage/myInfo.do');
  await act('moves to another address', async () => {
    await pickAddress('새담마을 1단지', '가온시 새담동 새담로 4 (새담마을 1단지)');
    await page.getByLabel('상세 주소').fill('103동 705호');
    await button('저장').click();
  });
  await load('/main.do');
  await act('logs out', () => button('로그아웃').click());
  await load('/login/login.do?returnUrl=/mypage/withdrawForm.do');
  await act('logs in again', () => enter('gaon2026!'));
  await load('/mypage/withdrawForm.do');
  await act('ends the membership', async () => {
    await page.getByLabel('비밀번호', { exact: true }).fill('gaon2026!');
    await page.getByLabel('위 내용을 확인했고 탈퇴에 동의합니다').check();
    await button('회원 탈퇴').click();
    await settle();
  });
}
