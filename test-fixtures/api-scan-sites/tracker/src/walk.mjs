export default async function walk({ page, load, act, shot, sleep }) {
  const button = (name, on = page) => on.getByRole('button', { name, exact: true });
  const option = (name) => page.getByRole('option', { name, exact: true });
  const card = (id) => page.locator(`[data-issue="${id}"]`);
  async function drag(from, to) {
    const start = await from.boundingBox();
    const end = await to.boundingBox();
    await page.mouse.move(start.x + start.width / 2, start.y + 40);
    await page.mouse.down();
    await page.mouse.move(end.x + end.width / 2, end.y + 8, { steps: 14 });
    await page.mouse.up();
  }

  await load('/');
  await act('picks a label to filter the board', async () => {
    await button('Label').click();
    await option('Bug').click();
  });
  await act('types into the filter and clears it', async () => {
    await page.keyboard.press('/');
    await page.keyboard.type('door', { delay: 60 });
    await sleep(500);
    await button('Clear all').click();
  });
  await act('looks for an issue in the command palette', async () => {
    await page.keyboard.press('Control+k');
    await page.getByLabel('Search issues or run a command').waitFor();
    await page.keyboard.type('refund', { delay: 70 });
    await page.getByRole('option', { name: /Refund emails/ }).waitFor();
    await shot('10-palette');
    await page.keyboard.press('Enter');
  });
  await load('/issue/PLT-248');
  await load('/team/PLT/list');
  await load('/issues');
  await act('scrolls down the list of all issues', async () => {
    await page.mouse.move(700, 500);
    for (let turn = 0; turn < 12; turn += 1) { await page.mouse.wheel(0, 420); await sleep(120); }
  });
  await load('/team/PLT/cycles');
  await shot('4-cycles');
  await load('/insights');
  await shot('5-insights');
  await act('looks at half a year', () => button('26 weeks').click());
  await load('/login');
  await shot('6-login');
  await act('mistypes the password', async () => {
    await page.getByLabel('Email').fill('demo@example.test');
    await page.getByLabel('Password').fill('demo');
    await button('Sign in').click();
  });
  await act('signs in', async () => {
    await page.getByLabel('Password').fill('demo-pass');
    await page.keyboard.press('Enter');
  });
  await load('/team/PLT/board');
  await sleep(4000);
  await shot('1-home');
  await act('drags a card to In progress', () => drag(card('PLT-240'), card('PLT-248')));
  await act('changes the status with the keyboard', async () => {
    await card('PLT-240').getByRole('link').focus();
    await page.keyboard.press('s');
    await page.keyboard.type('review');
    await page.keyboard.press('Enter');
  });
  await act('writes a new issue', async () => {
    await page.keyboard.press('c');
    const form = page.getByRole('dialog', { name: 'New issue' });
    await form.getByLabel('Title').fill('Door screen shows the name of the last member');
    await form.getByLabel('Description').fill('The screen beside the door keeps the old name until somebody else comes.');
    await button('Priority', form).click();
    await option('High').click();
    await shot('8-new-issue');
    await button('Create issue', form).click();
  });
  await load('/issue/PLT-248');
  await shot('3-issue');
  await act('writes a comment', async () => {
    await page.getByLabel('Comment').fill('I can test this with a real refund today.');
    await button('Comment').click();
  });
  await load('/team/PLT/list');
  await shot('2-list');
  await load('/inbox');
  await act('opens a new message', () => page.getByRole('button', { name: /Refund emails go out twice/ }).click());
  await shot('7-inbox');
  await act('marks the rest as read', () => button('Mark all as read').click());
  await load('/settings');
  await shot('9-settings');
  await act('switches a mail on', () => page.getByRole('switch', { name: 'One of my issues moves' }).check());
  await act('signs out in the account menu', async () => {
    await button('Account').click();
    await option('Sign out').click();
  });
  await load('/settings');
  await act('signs in where the settings ask for it', async () => {
    await page.getByRole('main').getByRole('button', { name: 'Sign in' }).click();
    await page.getByLabel('Email').fill('demo@example.test');
    await page.getByLabel('Password').fill('demo-pass');
    await page.keyboard.press('Enter');
  });
  await act('deletes the workspace', async () => {
    await button('Delete Larkfield').click();
    await page.getByLabel('Type Larkfield to go on').fill('Larkfield');
    await button('Delete this workspace').click();
  });
}
