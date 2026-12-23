export default async function walk({ page, load, act, shot, sleep }) {
  const button = (name, on = page) => on.getByRole('button', { name, exact: true });
  const link = (name, on = page) => on.getByRole('link', { name, exact: true });
  // The pointer waits beside the page so that no card loads anything early.
  const open = async (path) => { await page.mouse.move(3, 700); await load(path); };
  const enter = async (password) => {
    await page.getByLabel('Email').fill('demo@example.test');
    await page.getByLabel('Password').fill(password);
    await page.keyboard.press('Enter');
  };

  await open('/');
  await shot('1-home');
  await act('subscribes to the monthly letter', async () => {
    await page.getByLabel('Email').fill('reader@example.test');
    await button('Subscribe').click();
  });
  await act('rests on See all courses', () => link('See all courses').hover());
  await act('clicks See all courses', () => link('See all courses').click());
  await act('picks a subject and an order', async () => {
    await button('Science').click();
    await sleep(300);
    await page.getByLabel('Sort by').selectOption('newest');
  });
  await act('goes back to all subjects and turns to page 2', async () => {
    await button('All').click();
    await sleep(300);
    await button('Page 2').click();
  });
  await open('/courses');
  await shot('2-courses');
  await act('rests on a card and clicks it', async () => {
    const card = page.getByRole('link', { name: /^Kitchen chemistry/ });
    await card.hover();
    await sleep(500);
    await card.click();
  });
  await open('/courses/bread-and-time');
  await sleep(500);
  await shot('3-course');
  await act('reads more reviews', () => button('Show more reviews').click());
  await act('sorts the reviews', () => page.getByLabel('Sort by').selectOption('worst'));
  await act('opens the first lesson', () => link('A living starter').click());
  await open('/courses/bookbinding-by-hand/lessons/paper-and-grain');
  await act('goes on and takes the quiz', async () => {
    await button('Go on').click();
    await sleep(300);
    await button('Take the quiz').click();
    await page.getByLabel('From head to tail').check();
    await page.getByLabel('The fold cracks and springs back').check();
    await button('Check my answers').click();
  });
  await act('goes back to the course and on to its teacher', async () => {
    await link('Bookbinding by hand').first().click();
    await link('Ines Marrow').click();
  });
  await open('/teachers/ines-marrow');
  await shot('5-teacher');
  await act('writes to the teacher', async () => {
    await button('Write to Ines').click();
    await page.getByLabel('Your name').fill('Robin');
    await page.getByLabel('Email').fill('reader@example.test');
    await page.getByLabel('Message').fill('Which paper should I start with?');
    await button('Send message').click();
    await button('Done').click();
  });
  await act('clicks the name of the school', () => link('Academy').click());
  await act('searches with the slash key', async () => {
    await page.keyboard.press('/');
    await page.getByRole('searchbox').waitFor();
    await page.keyboard.type('ma', { delay: 70 });
    await sleep(600);
    await page.keyboard.type('ps', { delay: 70 });
    await sleep(600);
  });
  await shot('6-search');

  await open('/login');
  await shot('7-login');
  await act('mistypes the password', () => enter('demo'));
  await act('logs in', () => enter('demo-pass'));
  await open('/learn');
  await shot('8-learn');
  await act('continues a course and reads two parts', async () => {
    await link('Continue').first().click();
    await button('Go on').click();
    await sleep(500);
    await button('Finish the lesson').click();
  });
  await open('/courses/bookbinding-by-hand/lessons/sewing-on-tapes');
  await act('reads one part', () => button('Go on').click());
  await sleep(700);
  await page.evaluate(() => scrollTo({ top: 0, behavior: 'instant' }));
  await shot('4-lesson');
  await open('/courses/mending-clothes');
  await act('enrolls in a free course', () => button('Enroll for free').click());
  await open('/courses/how-cities-grew');
  await act('goes to the checkout', () => link('Buy this course').click());
  await open('/checkout/bread-and-time');
  await shot('9-checkout');
  await act('buys a course', async () => {
    await page.getByRole('checkbox').check();
    await button('Pay $45').click();
  });
  await open('/account');
  await shot('10-account');
  await act('changes the profile', async () => {
    await page.getByLabel('Name').fill('Robin D.');
    await page.getByLabel('Time you want to give each week').selectOption('120');
    await button('Save changes').click();
  });
  await act('opens the account from the menu', async () => {
    await link('My courses').click();
    await button('Robin D.').click();
    await link('Account').click();
  });
  await act('logs out', async () => {
    await button('Robin D.').click();
    await button('Log out').click();
  });
  await open('/login?next=/account/close');
  await act('logs in again', () => enter('demo-pass'));
  await open('/account/close');
  await shot('11-close');
  await act('closes the account', async () => {
    await page.getByLabel('Type your email to confirm').fill('demo@example.test');
    await button('Close my account for good').click();
  });
}
