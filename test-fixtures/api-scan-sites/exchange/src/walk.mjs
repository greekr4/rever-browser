export default async function walk({ page, load, act, shot, sleep }) {
  const button = (name, on = page) => on.getByRole('button', { name, exact: true });
  await load('/');
  await shot('1-markets');
  await act('scrolls down the list of coins', async () => {
    for (let turn = 0; turn < 6; turn += 1) { await page.mouse.move(500, 500); await page.mouse.wheel(0, 320); await sleep(120); }
  });
  await act('reads older announcements', () => button('Older announcements').click());
  await load('/trade/ALD-USD');
  await sleep(1500);
  await act('picks the 5 minute chart', () => button('5m').click());
  await act('drags the chart to older days', async () => {
    const box = await page.locator('canvas').boundingBox();
    for (let turn = 0; turn < 3; turn += 1) {
      await page.mouse.move(box.x + 80, box.y + 160);
      await page.mouse.down();
      await page.mouse.move(box.x + box.width - 120, box.y + 170, { steps: 12 });
      await page.mouse.up();
    }
  });
  await act('types an amount into the order form', async () => {
    await page.getByLabel('Amount').click();
    await page.keyboard.type('2.5', { delay: 60 });
    await sleep(700);
  });
  await act('opens About Alder', () => button('About Alder').click());
  await load('/convert');
  await act('types an amount to convert', async () => {
    await page.getByRole('textbox', { name: 'You give' }).click();
    await page.keyboard.type('12', { delay: 60 });
    await sleep(600);
  });
  await shot('3-convert');
  await load('/fees');
  await act('opens the networks of a coin', () => page.getByRole('button', { name: /^Alder/ }).click());
  await shot('4-fees');
  await load('/login');
  await shot('5-login');
  await act('mistypes the password', async () => {
    await page.getByLabel('Email').fill('demo@example.test');
    await page.getByLabel('Password').fill('demo');
    await button('Log in').click();
  });
  await act('logs in', async () => {
    await page.getByLabel('Password').fill('demo-pass');
    await page.keyboard.press('Enter');
  });
  await load('/wallet');
  await shot('6-wallet');
  await load('/orders');
  await act('opens the history and older orders', async () => {
    await button('History').click();
    await sleep(300);
    await button('Show older orders').click();
  });
  await shot('7-orders');
  await load('/trade/ALD-USD');
  await sleep(1200);
  await shot('2-trade');
  await act('cancels an open order', () => button('Cancel').first().click());
  await act('buys a coin', async () => {
    await page.getByLabel('Amount').click();
    await page.keyboard.type('1.5', { delay: 60 });
    await sleep(800);
    await button('Buy ALD').click();
    await button('Place order').click();
  });
  await load('/wallet');
  await act('withdraws a coin', async () => {
    await button('Withdraw').first().click();
    await sleep(300);
    await page.getByLabel('Address').fill('ald1qpractice0000000000000000demo');
    await page.getByRole('textbox', { name: 'Amount' }).fill('1');
    await button('Continue').click();
    await button('Withdraw now').click();
  });
}
