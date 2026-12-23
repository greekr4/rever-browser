export default async function walk({ page, load, act, shot, sleep }) {
  const button = (name, on = page) => on.getByRole('button', { name, exact: true });
  const message = page.getByLabel('Message', { exact: true });
  const chats = page.getByRole('navigation', { name: 'Your chats' });
  const help = page.frameLocator('iframe[title="Help"]');
  const answered = () => page.getByRole('button', { name: 'Send', exact: true }).waitFor();
  const type = async (text) => { await message.click(); await page.keyboard.type(text, { delay: 25 }); };
  const menu = async (title, item) => {
    const row = chats.getByRole('listitem').filter({ hasText: title }).first();
    await row.hover();
    await row.getByRole('button').click();
    await page.getByRole('menuitem', { name: item }).click();
  };

  await load('/');
  await sleep(400);
  await shot('1-home');
  await act('asks how to turn cups into grams', async () => {
    await type('How many grams are in 2 cups of flour?');
    await page.keyboard.press('Enter');
    await answered();
  });
  await act('gives a thumb up', () => button('Good answer').click());
  await act('looks into the prompt library and takes a prompt for a hike', async () => {
    await button('Prompt library').click();
    await sleep(300);
    await button('Travel').click();
    await sleep(300);
    await shot('8-library');
    await page.getByRole('button', { name: /^Packing list/ }).click();
    await sleep(300);
    await page.keyboard.type('4');
  });
  await act('sends the prompt and stops the answer', async () => {
    await page.keyboard.press('Enter');
    await sleep(1600);
    await button('Stop').click();
  });
  await act('opens the help and reads how sharing works', async () => {
    await button('Help').click();
    await help.getByRole('button', { name: /^Share a chat/ }).click();
    await help.getByRole('link', { name: 'See a shared chat' }).waitFor();
    await shot('9-help');
  });
  await act('writes to the support', async () => {
    await help.getByRole('button', { name: 'Write to us' }).click();
    await help.getByLabel('Your email').fill('mira@example.test');
    await help.getByLabel('What happened?').fill('The answer stopped in the middle of a table.');
    await help.getByRole('button', { name: 'Send' }).click();
    await help.getByText(/has the number/).waitFor();
    await help.getByRole('button', { name: 'Close help' }).click();
  });
  await load('/share/s_e23gkq5yz3');
  await sleep(300);
  await shot('6-share');
  await load('/login');
  await shot('5-login');
  await act('mistypes the password', async () => {
    await page.getByLabel('Email').fill('demo@example.test');
    await page.getByLabel('Password').fill('demo');
    await button('Log in').click();
    await page.getByRole('alert').waitFor();
  });
  await act('logs in', async () => {
    await page.getByLabel('Password').fill('demo-pass');
    await page.keyboard.press('Enter');
    await chats.getByText('Pasta for two tonight').waitFor();
  });
  await act('scrolls down the history', async () => {
    await chats.hover();
    for (let turn = 0; turn < 8; turn += 1) { await page.mouse.wheel(0, 300); await sleep(120); }
  });
  await act('looks for a chat about SQL', async () => {
    await page.keyboard.press('Control+k');
    await page.keyboard.type('query', { delay: 70 });
    await chats.getByText('Slow query in the shop').waitFor();
    await sleep(300);
    await shot('10-search');
  });
  await act('opens the chat it found', async () => {
    await chats.getByText('Orders per customer').click();
    await page.getByRole('heading', { name: 'Orders per customer' }).waitFor();
  });
  await load('/c/c_l00pa318jr');
  await sleep(300);
  await act('adds a list of guests to a new chat', async () => {
    await button('New chat').click();
    await page.getByRole('heading', { name: /^What is on your mind/ }).waitFor();
    await page.locator('input[type=file]').setInputFiles({
      name: 'spring-party.csv',
      mimeType: 'text/csv',
      buffer: Buffer.from('name,seats,brings\nMira,2,salad\nTomas,4,bread\nIlse,1,music\nJonah,3,lemonade\nPriya,2,cake\n'),
    });
    await page.getByRole('button', { name: 'Remove spring-party.csv' }).waitFor();
  });
  await act('asks about the list', async () => {
    await type('What does this list hold?');
    await page.keyboard.press('Enter');
    await answered();
  });
  await act('picks the Deep model and asks why the sky is blue', async () => {
    await page.getByRole('button', { name: /^Model/ }).click();
    await page.getByRole('option', { name: /^Deep/ }).click();
    await type('Why is the sky blue?');
    await page.keyboard.press('Enter');
    await answered();
  });
  await act('asks for another answer', async () => {
    await button('Try again').click();
    await sleep(500);
    await answered();
  });
  await act('rates it down and says why', async () => {
    await button('Bad answer').last().click();
    await button('Not what I asked').click();
  });
  await act('edits the question', async () => {
    const question = page.getByText('Why is the sky blue?');
    await question.hover();
    await button('Edit').last().click();
    await page.getByLabel('Edit your question').fill('Why is the light red at sunset and the sky blue at noon?');
    await button('Ask again').click();
    await sleep(500);
    await answered();
  });
  await shot('3-answer');
  await act('renames an old chat', async () => {
    await menu('Pasta for two tonight', 'Rename');
    await page.keyboard.type('Pasta for Thursday');
    await page.keyboard.press('Enter');
  });
  await act('shares it', async () => {
    await menu('Pasta for Thursday', 'Share');
    await button('Create link').click();
    await page.getByLabel('Link', { exact: true }).waitFor();
    await sleep(200);
    await shot('4-share-window');
    await page.keyboard.press('Escape');
  });
  await act('deletes another one', async () => {
    await menu('Yellow leaves in the hallway', 'Delete');
    await button('Delete chat').click();
  });
  await act('reads an old script in dark mode', async () => {
    await chats.getByText('Script for the club accounts').click();
    await button('Dark mode').click();
    await page.getByText('import csv').waitFor();
    await sleep(300);
    await shot('11-dark');
    await button('Light mode').click();
  });
  await load('/c/c_7iycgpktan');
  await sleep(300);
  await shot('2-chat');
  await load('/settings');
  await sleep(300);
  await shot('7-settings');
  await act('writes what every answer should know', async () => {
    await page.getByRole('textbox').last().fill('I cook for two and I have a small kitchen. Use metric units. Keep lists short.');
    await page.getByLabel('Warm').check();
    await button('Save').click();
  });
  await act('switches the memory off and forgets one line', async () => {
    await page.getByRole('switch').click();
    await page.getByRole('button', { name: /^Forget: Lives in a flat/ }).click();
  });
  await act('deletes all chats', async () => {
    await button('Delete all chats').click();
    await button('Delete all').click();
    await page.getByText('All chats are gone.').waitFor();
  });
  await act('deletes the account', async () => {
    await button('Delete account').click();
    await page.getByLabel('Password').fill('demo-pass');
    await button('Delete for good').click();
    await page.getByText('You are a guest').waitFor();
  });
}
