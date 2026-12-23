export default async function walk({ page, load, act, shot, sleep }) {
  const button = (name, on = page) => on.getByRole('button', { name, exact: true });
  const dialog = page.getByRole('dialog');
  await load('/');
  await shot('1-home');
  await act('types an address and picks it from the list', async () => {
    await page.getByRole('combobox', { name: 'Your address' }).click();
    await page.keyboard.type('14 lantern', { delay: 45 });
    await page.getByRole('option').first().click();
  });
  await load('/area/old-harbor');
  await shot('2-area');
  await act('scrolls down to more places', async () => {
    for (let turn = 0; turn < 8; turn += 1) { await page.mouse.move(600, 500); await page.mouse.wheel(0, 420); await sleep(160); }
  });
  await act('filters for noodles and sorts by rating', async () => {
    await button('Noodles').click();
    await page.getByLabel('Sort by').selectOption('rating');
    await page.getByLabel('Open now').check();
  });
  await load('/place/fornello-corner');
  await act('opens a pizza', async () => {
    await page.getByRole('button', { name: /^Salami Piccante/ }).click();
    await dialog.getByText('32 cm').click();
    await dialog.getByText('Olives').click();
  });
  await shot('4-dish');
  await act('adds it to the basket', () => dialog.getByRole('button', { name: /^Add for/ }).click());
  await act('adds a dessert', async () => {
    await page.getByRole('button', { name: /^Almond Cookies/ }).click();
    await dialog.getByLabel('Note for the kitchen').fill('Two spoons please');
    await dialog.getByRole('button', { name: /^Add for/ }).click();
  });
  await act('takes one more pizza', () => button('One more Salami Piccante').click());
  await act('types a voucher code', async () => {
    await button('Add a voucher code').click();
    await page.getByLabel('Voucher code').fill('SUPPER10');
    await page.keyboard.press('Enter');
  });
  await act('reads the reviews', async () => {
    await page.getByRole('tab', { name: 'Reviews' }).click();
    await button('Show more reviews').click();
  });
  await shot('5-reviews');
  await load('/place/fornello-corner');
  await shot('3-place');
  await load('/login');
  await shot('6-login');
  await act('mistypes the password', async () => {
    await page.getByLabel('Email').fill('demo@example.test');
    await page.getByLabel('Password').fill('demo');
    await button('Log in').click();
  });
  await act('logs in', async () => {
    await page.getByLabel('Password').fill('demo-pass');
    await page.keyboard.press('Enter');
  });
  await load('/checkout');
  await shot('7-checkout');
  await act('pays for the order', async () => {
    await page.getByText('19:45 to 20:00').click();
    await page.getByRole('button', { name: /^Pay/ }).click();
    await sleep(600);
  });
  await load('/orders');
  await shot('8-orders');
  await act('looks at older orders and orders one again', async () => {
    await button('Show older orders').click();
    await sleep(300);
    await button('Order again').first().click();
  });
  await load('/track/R7KQ2M');
  await sleep(4600);
  await shot('9-track');
  let link;
  await act('shares the trip', async () => {
    await button('Share this trip').click();
    link = await page.getByLabel('Link').inputValue();
  });
  await shot('10-share');
  await load(new URL(link).pathname);
  await shot('11-shared');
  await load('/account');
  await shot('12-account');
  await act('deletes the account', async () => {
    await button('Delete account').click();
    await page.getByLabel('I understand').check();
    await button('Delete it').click();
  });
}
