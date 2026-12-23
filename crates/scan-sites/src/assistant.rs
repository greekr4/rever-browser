//! The assistant copy: a chat page with written answers and no model behind it. The
//! answer to a question comes as a stream of small pieces over a POST. A help widget
//! lives in a frame on an origin of its own.

use std::cmp::Reverse;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};

use crate::{
    auth,
    site::{Call, Fail, Page, Route, Site, Static},
};

/// The port of the help widget.
const HELP: u16 = 8224;

/// The one account: email, password, name.
const DEMO: (&str, &str, &str) = ("demo@example.test", "demo-pass", "Robin Vale");

/// A sign in holds for a day.
const DAY_SECONDS: i64 = 86_400;

/// The clock of the history: 2026-12-02T09:30:00Z. It stands still so that every run
/// sees the same days in the side bar.
const NOW: i64 = 1_796_203_800_000;
const HOUR: i64 = 3_600_000;

/// Chats in one page of the history.
const PAGE: usize = 24;

/// The most a file may hold.
const MAX_FILE: u64 = 400_000;

/// Id, name, what it is for, the milliseconds between two pieces, needs a sign in.
const MODELS: [(&str, &str, &str, u64, bool); 3] = [
    (
        "compact",
        "Compact",
        "Short answers for small questions",
        28,
        false,
    ),
    (
        "balanced",
        "Balanced",
        "The right length for most things",
        42,
        false,
    ),
    ("deep", "Deep", "Takes its time and explains why", 55, true),
];

/// What the assistant knows about one subject.
struct Topic {
    title: &'static str,
    /// The words of a question that lead here. The topic with the most of them wins.
    words: &'static str,
    /// Up to three parts with `===` between them. A longer answer has more of them.
    text: &'static str,
    /// Another take on the same subject.
    other: &'static str,
}

const TOPICS: [Topic; 22] = [
    Topic {
        title: "Lemon pasta in twenty minutes",
        words: "pasta spaghetti lemon noodles dinner tonight",
        text: "Here is a lemon pasta that takes twenty minutes and feeds two.

### You need

- 200 g spaghetti
- 1 lemon
- 40 g butter
- 50 g grated hard cheese
- Salt and black pepper
===
### Do this

1. Boil the pasta in salted water. Take it out one minute early.
2. Keep a cup of the water. It holds the sauce together.
3. Melt the butter on a low heat with the zest of the lemon.
4. Add the pasta and half of the water. Stir until it shines.
5. Take the pan off the heat. Stir in the cheese and two spoons of lemon juice.
===
### Why it works

The starch in the water binds the butter and the cheese into a smooth sauce. Heat breaks that bond. This is why the cheese goes in last.

If the sauce turns grainy then add a splash of hot water and stir hard for ten seconds.",
        other: "A version in one pan works well too.

1. Fry two cloves of garlic in oil for one minute.
2. Add 200 g of short pasta and 500 ml of hot stock.
3. Simmer for ten minutes and stir often.
4. Add a cup of frozen peas and the juice of half a lemon.
5. Cook for two more minutes and finish with cheese.

You wash one pan and the sauce makes itself.",
    },
    Topic {
        title: "A first loaf of bread",
        words: "bread loaf bake baking dough sourdough yeast",
        text: "Start with a loaf that needs no kneading. Time does the work.

| Step | What you do | Time |
|---|---|---|
| Mix | 500 g flour with 350 g water, 10 g salt and 2 g dry yeast | 5 minutes |
| Rest | Cover the bowl and leave it on the counter | 12 hours |
| Shape | Fold the dough into a ball on a floured board | 5 minutes |
| Rise | Let it sit under a cloth | 1 hour |
| Bake | Use a hot pot with a lid at 230 °C | 45 minutes |
===
Take the lid off for the last 15 minutes. That gives you a dark crust.

The loaf is done when it sounds hollow on the bottom. Let it cool for an hour before you cut it because the inside still sets.
===
### If it goes wrong

- **Flat loaf:** it rested too long. Try 10 hours in a warm kitchen.
- **Dense crumb:** the yeast was old or the water was cold.
- **Pale crust:** leave the lid off for five more minutes.",
        other: "You can also bake rolls on the same day.

1. Mix 500 g flour with 320 g warm water, 10 g salt and 7 g dry yeast.
2. Knead for ten minutes until the dough is smooth.
3. Let it rise for one hour.
4. Cut it into ten pieces and roll each one into a ball.
5. Wait 30 minutes and bake at 210 °C for 18 minutes.

Rolls forgive more than a loaf and they freeze well.",
    },
    Topic {
        title: "A big pot of lentil soup",
        words: "soup lentil lentils stew freeze freezer",
        text: "This soup feeds six and tastes better on the second day.

### You need

- 300 g red lentils
- 2 onions, 3 carrots and 2 cloves of garlic
- 1 tin of chopped tomatoes
- 1.5 litres of stock
- 2 teaspoons of cumin
===
### Do this

1. Fry the onions and carrots in oil for eight minutes.
2. Add the garlic and the cumin and stir for one minute.
3. Add the lentils, the tomatoes and the stock.
4. Simmer for 25 minutes.
5. Add salt and a squeeze of lemon at the end.
===
### Keep some for later

The soup keeps for four days in the fridge and three months in the freezer. Leave two fingers of space in each box because it grows when it freezes.",
        other: "For a stew that you can eat with a fork use brown lentils.

- Take 1 litre of stock in place of 1.5 litres.
- Add two potatoes in small cubes.
- Cook it for 40 minutes with the lid half open.
- Stir in a handful of spinach before you serve it.

A spoon of vinegar wakes the whole pot up.",
    },
    Topic {
        title: "Packing list for the mountains",
        words: "pack packing hike hiking mountain mountains trail rucksack",
        text: "Pack for the coldest evening and not for the warmest noon. This list is for three days in a hut.

### Wear

- Boots that you have walked in before
- Two pairs of wool socks
- A warm layer and a rain jacket

### Carry

- 1.5 litres of water
- A map on paper and a charged phone
- A head torch with fresh batteries
- Plasters and a foil blanket
===
### Weight

| Part | Goal |
|---|---|
| Rucksack | 1.2 kg |
| Clothes | 2.5 kg |
| Food and water | 2.5 kg |
| Everything else | 1 kg |

Keep the total below 8 kg. Your knees will notice it on the second day.
===
### Before you leave

1. Tell somebody your route and when you will be back.
2. Look at the weather at six in the morning. Storms often build after noon.
3. Note the number of the mountain rescue on paper.",
        other: "If you only go for one day then half of it is enough.

- Water, bread and fruit
- A rain jacket and one warm layer
- Sun cream and a hat
- A map and a phone
- Plasters

Put the jacket on top. It is the thing you will need fast.",
    },
    Topic {
        title: "A slow weekend in a new city",
        words: "trip weekend city itinerary days travel visit sightseeing",
        text: "Pick one thing for each half of the day. A free evening is worth more than a third museum.

| | Morning | Afternoon | Evening |
|---|---|---|---|
| Friday | Arrive and drop the bags | Walk the old town | Eat near your bed |
| Saturday | Go to the market hall | One museum | A view at sunset |
| Sunday | A long breakfast | A park or the river | Take the train home |
===
### Three habits that help

- Book one table for Saturday. Leave the other meals open.
- Buy a day ticket for the bus on the first morning.
- Keep a list of indoor places in case it rains.
===
### What it costs

Plan 90 to 140 for a room and 45 for food each day. Museums are often free on the first Sunday of the month.",
        other: "You could build the weekend around food.

1. **Friday evening:** a street with small bars. Take one plate in each.
2. **Saturday morning:** the market hall before ten.
3. **Saturday afternoon:** a cooking class for three hours.
4. **Sunday:** a bakery walk through a quarter without sights.

It costs about the same and you talk to more people.",
    },
    Topic {
        title: "How savings grow",
        words: "interest compound savings save saving invest years",
        text: "Compound interest means that your interest earns interest too.

```formula
A = P × (1 + r / n)^{n × t}
```

- `P` is what you put in
- `r` is the rate for one year
- `n` is how often the bank pays in a year
- `t` is the number of years
===
### An example

You put in 5,000 at 3% and the bank pays every month.

| After | You have |
|---|---|
| 1 year | 5,152.08 |
| 5 years | 5,808.08 |
| 10 years | 6,746.77 |
| 20 years | 9,103.77 |
===
### A quick check

Divide 72 by the rate. That is about how many years your money needs to double. At 3% it takes 24 years and at 6% it takes 12.

Prices rise as well. Take 2% off the rate to see what you really gain.",
        other: "Most people save a little each month. Then this formula fits better.

```formula
A = m × ((1 + i)^{k} - 1) / i
```

Here `m` is the amount for each month, `i` is the rate for one month and `k` is the number of months.

With 200 a month at 3% a year you have 27,948.28 after ten years. You paid in 24,000 of it.",
    },
    Topic {
        title: "Percentages in your head",
        words: "percent percentage discount tip vat tax",
        text: "Start with 10% because that only moves the point. Build the rest from it.

- **10%** of 240 is 24
- **5%** is half of that and makes 12
- **1%** of 240 is 2.4
- **18%** is 10 and 5 and three times 1. That makes 43.2
===
### Two rules worth knowing

1. You can swap the numbers. 8% of 50 is the same as 50% of 8.
2. A price that falls by 20% and rises by 20% does not come back. It ends at 96%.
===
### Going backwards

A coat costs 84 after 30% off. Divide by what is left to find the old price.

```formula
84 / 0.7 = 120
```",
        other: "Use fractions for the common ones.

| Percent | Fraction | Of 360 |
|---|---|---|
| 50% | one half | 180 |
| 25% | one quarter | 90 |
| 20% | one fifth | 72 |
| 12.5% | one eighth | 45 |

Most shop signs are one of these four.",
    },
    Topic {
        title: "Add up a column with Python",
        words: "python script csv code",
        text: "This script reads a CSV file and adds up one column for each category.

```python
import csv
from collections import defaultdict

totals = defaultdict(float)
with open(\"spending.csv\", newline=\"\") as file:
    for row in csv.DictReader(file):
        totals[row[\"category\"]] += float(row[\"amount\"])

for name, total in sorted(totals.items()):
    print(f\"{name:<16}{total:>10.2f}\")
```
===
### How to use it

1. Save it as `totals.py` next to your file.
2. Change `category` and `amount` to the names in the first line of your file.
3. Run `python3 totals.py`.
===
### When a number does not parse

Some files write `1.234,50`. Turn it around before you add it.

```python
amount = row[\"amount\"].replace(\".\", \"\").replace(\",\", \".\")
```

It is worth counting the rows you skip. A silent error is worse than a loud one.",
        other: "If you already use pandas then three lines do it.

```python
import pandas as pd

table = pd.read_csv(\"spending.csv\")
print(table.groupby(\"category\")[\"amount\"].sum().round(2))
```

Use the plain version for a script that you hand to somebody else. It needs nothing but Python.",
    },
    Topic {
        title: "Debounce in JavaScript",
        words: "javascript debounce function event typing js",
        text: "A debounced function waits until things are quiet. It runs once after the last call.

```js
function debounce(run, wait = 300) {
  let timer;
  return (...args) => {
    clearTimeout(timer);
    timer = setTimeout(() => run(...args), wait);
  };
}
```
===
Use it for a search box so that you ask once and not for every key.

```js
const search = debounce((text) => load(text), 250);
input.addEventListener('input', () => search(input.value));
```
===
### Debounce or throttle

- **Debounce** runs after the noise stops. Take it for typing and for a window that changes its size.
- **Throttle** runs at a steady pace during the noise. Take it for scrolling and for dragging.

Cancel the timer when the page goes away. Otherwise a late call works on something that is gone.",
        other: "Here is one that can also be cancelled.

```js
function debounce(run, wait = 300) {
  let timer;
  const later = (...args) => {
    clearTimeout(timer);
    timer = setTimeout(run, wait, ...args);
  };
  later.cancel = () => clearTimeout(timer);
  return later;
}
```

Call `later.cancel()` when the user leaves the page.",
    },
    Topic {
        title: "Look up a value in a sheet",
        words: "spreadsheet column cell sheet lookup row",
        text: "Say that names are in column A and prices are in column C. You typed a name into E2.

```text
=XLOOKUP(E2, A2:A200, C2:C200, \"not found\")
```

It looks for the name in the first range and gives you the price from the second one.
===
### In an older version

```text
=INDEX(C2:C200, MATCH(E2, A2:A200, 0))
```

The `0` at the end asks for an exact match. Without it you may get a wrong price and no warning.
===
### When it says not found

- A space hides behind the name. Try `TRIM(E2)`.
- One of the two is text and the other one is a number.
- The range stops above the row you need.",
        other: "If you want the sum of all rows with that name then use this one.

```text
=SUMIF(A2:A200, E2, C2:C200)
```

And this one counts them.

```text
=COUNTIF(A2:A200, E2)
```",
    },
    Topic {
        title: "Rows for each customer in SQL",
        words: "sql query join database customers orders",
        text: "Join the two tables and count per customer.

```sql
SELECT c.name,
       COUNT(o.id)   AS orders,
       SUM(o.amount) AS total
FROM customers c
LEFT JOIN orders o ON o.customer_id = c.id
GROUP BY c.id, c.name
ORDER BY total DESC;
```
===
The `LEFT JOIN` keeps customers without an order. They show up with a count of 0.

Use `COUNT(o.id)` and not `COUNT(*)`. The second one would count a customer without orders as 1.
===
### Make it fast

```sql
CREATE INDEX orders_by_customer ON orders (customer_id);
```

Without this index the database reads the whole orders table for the join.",
        other: "You can filter for the last thirty days inside the join.

```sql
SELECT c.name, COUNT(o.id) AS recent
FROM customers c
LEFT JOIN orders o
  ON o.customer_id = c.id
 AND o.placed_at > now() - interval '30 days'
GROUP BY c.id, c.name;
```

In a `WHERE` line the same filter would drop every customer without a recent order.",
    },
    Topic {
        title: "A polite no by email",
        words: "email mail decline polite invitation meeting reply",
        text: "Say no in the first line. Give one reason and offer one thing you can do.

```text
Hello Sam,

thank you for the invitation. I cannot join on Thursday because
the release takes the whole week.

Would a short written summary help? I can send one on Friday.

Best wishes
Robin
```
===
### Why this works

- The answer is in the first sentence and nobody has to guess.
- One reason is enough. A list of reasons sounds like an excuse.
- The offer shows that you care about the result.
===
### What to leave out

Skip words such as maybe and unfortunately. Do not promise another date if you do not mean it. A clear no today is kinder than a late one next week.",
        other: "A shorter one is fine for people you know well.

```text
Hello Sam,

I am out for Thursday. Go ahead without me.
Send me the notes and I will answer on Friday.

Robin
```

It is direct and still friendly.",
    },
    Topic {
        title: "A short cover letter",
        words: "cover letter job application apply career",
        text: "Keep it to three paragraphs and half a page.

1. **Why them.** Name one thing they do that you care about.
2. **Why you.** Tell one story with a number in it.
3. **What next.** Say when you can start and when you can talk.
===
### A first draft

```text
Your team repairs what others throw away. I have wanted to work
on that since I ran a repair evening in my own street.

In my last job I planned the spare parts for 14 workshops. We cut
the waiting time from nine days to four in one year.

I can start in March and I am free to talk on any afternoon.
```
===
### Check it like this

Read it aloud. Cut each sentence that would fit any other company. What is left is your letter.",
        other: "Try opening with the story and not with the company.

```text
Last winter 14 workshops waited nine days for a spare part.
I was the one who had to explain it. A year later it was four.
```

It is a small risk. People remember a scene better than a claim.",
    },
    Topic {
        title: "Eight weeks to 5 km",
        words: "run running 5k training race jog",
        text: "Three runs a week are enough. Walk whenever you cannot talk any more.

| Week | Run | Walk | Times |
|---|---|---|---|
| 1 | 1 minute | 2 minutes | 8 |
| 2 | 2 minutes | 2 minutes | 7 |
| 3 | 3 minutes | 2 minutes | 6 |
| 4 | 5 minutes | 2 minutes | 4 |
| 5 | 8 minutes | 2 minutes | 3 |
| 6 | 12 minutes | 2 minutes | 2 |
| 7 | 20 minutes | none | 1 |
| 8 | 30 minutes | none | 1 |
===
### Keep it easy

- Leave a day of rest between two runs.
- Go slower than you think you should.
- Repeat a week if it felt hard. Nobody counts.
===
### When something hurts

Sore muscles are fine and go away in two days. A sharp pain in a joint is not. Rest for three days and see a doctor if it comes back.",
        other: "You can also train by distance and not by time.

- Weeks 1 and 2: 2 km with as many breaks as you like
- Weeks 3 and 4: 3 km with three breaks
- Weeks 5 and 6: 4 km with one break
- Weeks 7 and 8: 5 km

Use the same flat route every time. Then you see how far you have come.",
    },
    Topic {
        title: "Falling asleep faster",
        words: "sleep asleep awake tired bedtime insomnia",
        text: "Start with the time you get up. Keep it the same for two weeks and that includes Sunday.

- Get daylight in the first hour of the day.
- Drink no coffee after two in the afternoon.
- Keep the bedroom at 18 °C.
- Put the phone in another room.
===
### When you lie awake

Get up after about twenty minutes. Read something dull on paper in dim light. Go back when your eyes get heavy. The bed should not be the place where you wait.
===
### When to ask for help

Talk to a doctor if it lasts for more than a month or if you fall asleep during the day. This list is for bad weeks and not for an illness.",
        other: "A fixed last hour helps many people.

1. **60 minutes before:** write down what is left for tomorrow.
2. **40 minutes before:** take a warm shower.
3. **20 minutes before:** read on paper.
4. **Lights out:** breathe in for four counts and out for six.

Do it in the same order each night. The order is what works.",
    },
    Topic {
        title: "Yellow leaves on a house plant",
        words: "plant plants leaves yellow watering houseplant soil",
        text: "It is water in most cases. Push a finger into the soil before you do anything else.

- **Wet soil and soft leaves:** you water too much.
- **Dry soil and crisp edges:** you water too little.
- **Only the lowest leaves:** the plant is just getting older.
===
### Save it from too much water

1. Take the plant out of its pot.
2. Cut off roots that are brown and soft.
3. Use fresh soil and a pot with a hole.
4. Wait a week before you water it again.
===
### A simple rule for the year

Most house plants want water when the top three centimetres are dry. That is about once a week in summer and once in two or three weeks in winter.",
        other: "If the water is right then look at the light.

- Leaves turn pale and stems get long: move it closer to the window.
- Brown spots on one side: the sun burns it. Move it one metre back.
- Yellow leaves with green veins: it needs iron. Take a feed for green plants.

Change one thing at a time and wait two weeks.",
    },
    Topic {
        title: "A gift that is not a mug",
        words: "gift gifts present birthday anniversary",
        text: "Think of what they complained about last month. A good gift removes a small trouble.

- **For the cook:** a sharp paring knife or a jar of good salt
- **For the traveller:** a small lamp that clips on a book
- **For the one who has everything:** two tickets and a date
- **For a child of ten:** a box to build a radio
===
### By budget

| Spend | Idea |
|---|---|
| 15 | A notebook with their first page written by you |
| 40 | A cooking evening for two at your place |
| 90 | A day course in something they always wanted to try |
===
### If you are late

Write a card that says what it is and when it comes. A promise with a date is a gift. A promise without one is not.",
        other: "Give time in place of a thing.

- A morning in which you look after the children
- A bike that you clean and repair
- Four walks and one in each season

Put it on paper and set the first date right away.",
    },
    Topic {
        title: "A budget that you will keep",
        words: "budget monthly spending rent money expenses",
        text: "Split what comes in after tax into three parts.

| Part | Share | Of 2,400 |
|---|---|---|
| What you must pay | 50% | 1,200 |
| What you like | 30% | 720 |
| What you keep | 20% | 480 |
===
### Make it run by itself

1. Move the last part away on the day your pay comes.
2. Pay all fixed costs from one account.
3. Put the fun money on a second card. When it is empty the month is over.
===
### If the rent is too high

Do not cut everything else to zero. Go to 60, 25 and 15 and look at it again after half a year. A budget that hurts lasts for three weeks.",
        other: "Some people do better with envelopes.

- Write down six kinds of spending and not more.
- Give each one an amount for the week.
- Take cash or use one sub account for each.
- What is left on Sunday goes to savings.

A week is easier to steer than a month.",
    },
    Topic {
        title: "Why the sky is blue",
        words: "sky blue light sunset colour colours physics",
        text: "Sunlight holds all colours. The air scatters blue light far more than red light and so blue reaches your eyes from every side.
===
### How much more

The strength depends on the wavelength.

```formula
I = k / λ^{4}
```

Blue light has about 450 nanometres and red light about 700. So blue is scattered nearly six times as much.
===
### And at sunset

The light then takes a longer way through the air. Most of the blue is gone before it arrives. What is left is orange and red.

Violet is scattered even more than blue. We still see blue because the sun sends less violet and our eyes are weak at that end.",
        other: "Try it in your kitchen.

1. Fill a tall glass with water.
2. Stir in a few drops of milk.
3. Shine a white torch through it from the side.

From the side the water looks blue. From the far end the lamp looks orange. The milk does what the air does.",
    },
    Topic {
        title: "Fifteen minutes of a new language",
        words: "language spanish italian vocabulary learn grammar speak",
        text: "A little each day beats two hours on Sunday. Split fifteen minutes like this.

1. **5 minutes:** repeat old words with cards.
2. **5 minutes:** listen to something easy and say it aloud.
3. **5 minutes:** write three sentences about your day.
===
### What to learn first

- The 300 most common words. They cover about half of what people say.
- Ten questions that you can ask anybody.
- The past tense before the future. You will tell stories sooner than plans.
===
### After a month

Find somebody to talk to once a week. Speak badly and often. Ask them to correct one kind of mistake only. More than that and you stop talking.",
        other: "If cards bore you then use one short text for a week.

- **Monday:** read it with a dictionary.
- **Tuesday and Wednesday:** listen and read along.
- **Thursday:** cover it and tell it in your own words.
- **Friday:** write a new ending.

You keep whole phrases and not single words.",
    },
    Topic {
        title: "Cups to grams",
        words: "cups cup grams convert gram ounces flour sugar",
        text: "A cup measures space and not weight. So each thing has its own number.

| One cup of | Grams |
|---|---|
| Flour | 125 |
| Sugar | 200 |
| Brown sugar | 220 |
| Butter | 227 |
| Rolled oats | 90 |
| Milk | 245 |
===
Spoon the flour into the cup and scrape it flat. If you press it then you get up to 160 g and a dry cake.
===
### Spoons

- 1 tablespoon is 15 ml and holds 8 g of flour or 12 g of sugar.
- 1 teaspoon is 5 ml and holds 6 g of salt.

Write the grams into your recipe once. You never have to look it up again.",
        other: "Without a table you can work it out from three numbers.

- Water: 240 g in a cup
- Sugar: a bit less than water
- Flour: about half of water

For half a cup or a third of a cup divide those. It is close enough for pancakes but not for a sponge cake.",
    },
    Topic {
        title: "Moving house in six weeks",
        words: "moving move flat apartment boxes house checklist",
        text: "Work backwards from the day of the move.

- **6 weeks before:** book the van and ask for the day off.
- **4 weeks before:** tell your bank, your insurance and your employer.
- **2 weeks before:** pack what you do not use every day.
- **1 week before:** read the meters and take photos of them.
- **The day itself:** carry the bed in first.
===
### Boxes that you can lift

1. Books go into small boxes and never above 15 kg.
2. Write the room on two sides and not on the lid.
3. Fill the gaps with towels and save the paper.
===
### One box for the first night

Put these into one box and take it in your own car: sheets, a lamp, soap, tea, a kettle, chargers and a screwdriver. You will not find anything else that evening.",
        other: "If you only have ten days then do it like this.

1. Give away what you would not buy again.
2. Pack one room each evening and start with the kitchen.
3. Ask four friends for three hours and not two friends for a day.
4. Order food for everybody before you begin.

The rest is only carrying.",
    },
];

/// Title, question and the hours since it was asked. The newest comes first.
const PAST: [(&str, &str, i64); 44] = [
    (
        "Pasta for two tonight",
        "What can I cook tonight with a lemon and some pasta?",
        2,
    ),
    (
        "Script for the club accounts",
        "Can you write a Python script that adds up a CSV file by category?",
        5,
    ),
    (
        "No to the Thursday meeting",
        "Help me decline a meeting invitation with a polite email.",
        20,
    ),
    (
        "Yellow leaves in the hallway",
        "Why does my plant get yellow leaves?",
        26,
    ),
    (
        "Hut trip in May",
        "What should I pack for three days of hiking from hut to hut?",
        31,
    ),
    (
        "How long until it doubles",
        "How does compound interest work if I save for ten years?",
        49,
    ),
    (
        "Present for my sister",
        "I need a birthday present for my sister who has everything.",
        54,
    ),
    (
        "Search box asks too often",
        "How do I write a debounce function in JavaScript?",
        74,
    ),
    (
        "Loaf without kneading",
        "What is the easiest bread to bake for a beginner?",
        80,
    ),
    (
        "Weekend by train",
        "Plan a calm weekend trip to a city I have never seen.",
        99,
    ),
    (
        "Orders per customer",
        "Which SQL query counts the orders of all customers?",
        104,
    ),
    (
        "Thirty percent off a coat",
        "How do I work out a discount of 30 percent backwards?",
        125,
    ),
    (
        "Tired but awake",
        "I lie awake for an hour every night. How do I fall asleep faster?",
        148,
    ),
    (
        "First 5 km",
        "Make me a training plan so that I can run 5k in spring.",
        172,
    ),
    (
        "Soup for the freezer",
        "Which soup with lentils can I freeze?",
        197,
    ),
    (
        "Money for the new flat",
        "How should I split my monthly budget when the rent goes up?",
        221,
    ),
    (
        "Letter to the repair shop",
        "Can you help me with a cover letter for a job in a workshop?",
        245,
    ),
    (
        "Blue sky for a six year old",
        "Why is the sky blue and the sunset red?",
        262,
    ),
    (
        "Prices from the second sheet",
        "How do I look up a price in another column of my spreadsheet?",
        290,
    ),
    (
        "Spanish before June",
        "How can I learn enough Spanish for a holiday in a few months?",
        318,
    ),
    (
        "Pancakes in grams",
        "Convert 2 cups of flour and half a cup of sugar to grams.",
        341,
    ),
    (
        "Boxes and a van",
        "I am moving to another apartment in January. What do I have to do?",
        366,
    ),
    (
        "Tip for a table of nine",
        "What is a quick way to work out an 18 percent tip?",
        390,
    ),
    (
        "Day hike with children",
        "What do we pack for one day in the mountains with two children?",
        437,
    ),
    (
        "Rolls for Sunday",
        "Can I bake bread rolls on the same day?",
        463,
    ),
    (
        "Anniversary of my parents",
        "Give me ideas for an anniversary gift for my parents.",
        510,
    ),
    (
        "Rename a few hundred files",
        "How do I go through many files with a Python script?",
        536,
    ),
    (
        "Answer to a late invitation",
        "What is a polite reply to an invitation that came too late?",
        581,
    ),
    (
        "Savings for a boat",
        "How much do I have after five years of saving with interest?",
        629,
    ),
    (
        "Fern in the bathroom",
        "How often do plants in a bathroom need watering?",
        676,
    ),
    (
        "Two days without a car",
        "Which itinerary works for two days in a city without a car?",
        701,
    ),
    (
        "Bedtime for shift work",
        "What is a good bedtime routine when I am tired at noon?",
        748,
    ),
    (
        "Stew that feeds eight",
        "I want a lentil stew that feeds eight people.",
        797,
    ),
    (
        "Slow query in the shop",
        "My SQL join of customers and orders is slow. What can I do?",
        845,
    ),
    (
        "Sum only paid rows",
        "How do I get the sum of a column but only for paid rows?",
        893,
    ),
    (
        "Back to running",
        "How do I start running again after a long break?",
        941,
    ),
    (
        "Where the money goes",
        "Where do I start if I want to track my spending?",
        990,
    ),
    (
        "Words that stick",
        "How do I keep vocabulary in my head when I learn a language?",
        1_062,
    ),
    (
        "Noodles for a crowd",
        "How much spaghetti do I need for dinner with twelve people?",
        1_134,
    ),
    (
        "Career change at forty",
        "How do I write a job application after a career change?",
        1_207,
    ),
    (
        "Scroll handler is slow",
        "Which function helps when a JavaScript event fires too often?",
        1_301,
    ),
    (
        "Checklist for the old flat",
        "What belongs on a checklist when I leave my flat?",
        1_398,
    ),
    (
        "Colours at noon and at dusk",
        "Why do colours look warmer in the light before sunset?",
        1_490,
    ),
    (
        "Butter by the cup",
        "How many grams are in a cup of butter?",
        1_583,
    ),
];

/// What people ask next. Another take on the subject answers all of them.
const NEXT: [&str; 4] = [
    "Is there another way?",
    "What else could I try?",
    "Can you show me a different version?",
    "Do you have one more option?",
];

/// Words that ask for another take on what came before.
const MORE: [&str; 6] = ["another", "else", "different", "other", "option", "more"];

/// Category, title, what it does, the text. A blank to fill in stands in brackets.
const PROMPTS: [(&str, &str, &str, &str); 20] = [
    (
        "Cooking",
        "Dinner from the fridge",
        "A meal out of what is left",
        "I have [three things from the fridge] and some pasta. What can I cook for dinner?",
    ),
    (
        "Cooking",
        "Recipe in grams",
        "Turns cups and ounces around",
        "Convert this recipe from cups to grams: [paste the recipe]",
    ),
    (
        "Cooking",
        "Cook once and eat four times",
        "A pot for the whole week",
        "Which soup or stew can I cook on Sunday and freeze for [number] people?",
    ),
    (
        "Cooking",
        "First loaf",
        "Bread with no machine",
        "Explain how I bake a loaf of bread with [kind of flour].",
    ),
    (
        "Travel",
        "Packing list",
        "Only what you will use",
        "What should I pack for [number] days of hiking in [month]?",
    ),
    (
        "Travel",
        "Slow city weekend",
        "Two days and no rush",
        "Plan a calm weekend trip to [city] for two people who like [interest].",
    ),
    (
        "Travel",
        "Phrases for the road",
        "Ten sentences that open doors",
        "Which phrases should I learn first in the language of [country]?",
    ),
    (
        "Writing",
        "Say no kindly",
        "A clear answer in five lines",
        "Write a polite email to decline an invitation to [event].",
    ),
    (
        "Writing",
        "Cover letter",
        "Half a page with one good story",
        "Help me with a cover letter for a job as [job]. My best story is [story].",
    ),
    (
        "Writing",
        "Late invitation",
        "Friendly and still clear",
        "Write a polite reply to an invitation to [event] that came too late.",
    ),
    (
        "Work",
        "Look up a price",
        "For two lists in one sheet",
        "Write a spreadsheet formula that looks up [value] in column [letter].",
    ),
    (
        "Work",
        "Sum for one name",
        "Adds only the rows you want",
        "Which spreadsheet formula gives the sum of a column for [name]?",
    ),
    (
        "Work",
        "Percent change",
        "Shows each step",
        "How many percent is the change from [number] to [number]?",
    ),
    (
        "Code",
        "Sum a CSV file",
        "A small script to keep",
        "Write a Python script that reads a CSV file and adds up [column].",
    ),
    (
        "Code",
        "Calm a noisy event",
        "Runs once when things are quiet",
        "Write a JavaScript function that waits until the typing in [field] stops.",
    ),
    (
        "Code",
        "Count with SQL",
        "With zero rows left in",
        "Write a SQL query that counts [rows] for each of my customers.",
    ),
    (
        "Home",
        "Plan a move",
        "Six weeks on one page",
        "Make a checklist for moving to another apartment on [date].",
    ),
    (
        "Home",
        "Monthly budget",
        "Three parts that you can keep",
        "Split my monthly budget of [amount] with a rent of [amount].",
    ),
    (
        "Home",
        "Sick house plant",
        "Finds the likely reason",
        "The leaves of my [plant] turn yellow. What is wrong?",
    ),
    (
        "Home",
        "Gift finder",
        "Three ideas and one for late",
        "I need a birthday gift for [person] who likes [thing].",
    ),
];

/// Slug, title, what it covers, the text.
const ARTICLES: [(&str, &str, &str, &str); 7] = [
    (
        "first-chat",
        "Start your first chat",
        "Ask and steer the answer",
        "Type a question and press Enter. Shift and Enter starts a new line.\n\nThe answer appears while it is written. Press Escape or the stop button when you have read enough. You keep the part that is there.\n\nPoint at your question and choose Edit to ask it in another way. Try again gives you a second take on the same question.",
    ),
    (
        "models",
        "Which model should I pick",
        "Compact, Balanced and Deep",
        "Compact answers in a few lines and is the fastest.\n\nBalanced is right for most questions and is picked when you start.\n\nDeep explains its reasons and takes longer. You need an account for it.\n\nYou can change the model in the middle of a chat. The next answer uses the new one.",
    ),
    (
        "files",
        "Add a file to a question",
        "Kinds and sizes",
        "Use the paper clip in the message box. You can add up to three files to one question.\n\nText, Markdown, CSV and JSON files are read. Pictures and PDF files are kept with the question but not read yet.\n\nA file can have up to 400 KB. We delete it together with the chat.",
    ),
    (
        "share-a-chat",
        "Share a chat with a link",
        "Who can read it",
        "Open a chat and choose Share. You get a link that works for everybody who has it. They need no account.\n\nThe page shows the questions and the answers. It shows neither your name nor your files.\n\nThe link stops working when you delete the chat.",
    ),
    (
        "memory",
        "What the memory keeps",
        "See it and clear it",
        "The memory holds short facts that you told us in a chat. An example is that you cook for two.\n\nYou find the whole list in the settings. Forget removes one line at once.\n\nSwitch the memory off and nothing new is kept.",
    ),
    (
        "without-account",
        "Use it without an account",
        "What you miss as a guest",
        "You can ask as much as you like without an account.\n\nA chat of a guest is gone when you close the page. The history, shared links, the settings and the memory need an account.",
    ),
    (
        "delete-data",
        "Delete your chats or your account",
        "It cannot be undone",
        "Delete one chat in its menu in the side bar.\n\nThe settings have a button that deletes all chats and one that closes the account. Both ask you first. We remove the data within a day and cannot bring it back.",
    ),
];

/// One question or one answer.
struct Message {
    id: String,
    /// The model that answered. Empty for a question.
    model: &'static str,
    text: String,
    files: Vec<Value>,
    /// How often the answer was asked for again.
    tries: u32,
    stopped: bool,
    /// `up`, `down` or `none`.
    rated: String,
}

impl Message {
    fn json(&self) -> Value {
        if self.model.is_empty() {
            return json!({ "id": self.id, "role": "user", "text": self.text, "files": self.files });
        }
        json!({ "id": self.id, "role": "assistant", "text": self.text, "model": self.model,
            "stopped": self.stopped, "rated": self.rated })
    }
}

struct Chat {
    id: String,
    title: String,
    /// The last change. The history is sorted by it.
    at: i64,
    /// Belongs to the account. A guest's chat does not.
    mine: bool,
    /// The id of its public link.
    share: Option<String>,
    messages: Vec<Message>,
}

impl Chat {
    /// Adds a question and what the assistant says to it.
    fn ask(&mut self, ids: (String, String), text: &str, model: &'static str, files: Vec<Value>) {
        let message = |id: String, model: &'static str, text: String, files: Vec<Value>| Message {
            id,
            model,
            text,
            files,
            tries: 0,
            stopped: false,
            rated: "none".to_owned(),
        };
        self.messages
            .push(message(ids.0, "", text.to_owned(), files));
        let answer = self.answer(model, 0);
        self.messages
            .push(message(ids.1, model, answer, Vec::new()));
    }

    /// The answer to the last question of the chat.
    fn answer(&self, model: &str, tries: u32) -> String {
        let asked: Vec<&Message> = self
            .messages
            .iter()
            .filter(|message| message.model.is_empty())
            .collect();
        let Some((last, before)) = asked.split_last() else {
            return String::new();
        };
        let read: String = last.files.iter().map(describe).collect();
        let more = words(&last.text).any(|word| MORE.contains(&word.as_str()));
        let earlier = || before.iter().rev().find_map(|asked| topic(&asked.text));
        let (topic, again) = match topic(&last.text) {
            Some(topic) => (topic, tries % 2 == 1),
            None => match earlier().filter(|_| more) {
                Some(topic) => (topic, tries.is_multiple_of(2)),
                None if read.is_empty() => return open_answer(&last.text, tries),
                None => {
                    return format!(
                        "{read}What would you like to do with it? I can write a Python script or a spreadsheet formula for it."
                    );
                }
            },
        };
        let parts = match model {
            "compact" => 1,
            "balanced" => 2,
            _ => 3,
        };
        let text = match again {
            true => topic.other.to_owned(),
            false => topic
                .text
                .split("\n===\n")
                .take(parts)
                .collect::<Vec<_>>()
                .join("\n\n"),
        };
        format!("{read}{text}")
    }
}

/// Everything a run can change. Fresh data is the same for every run.
pub struct State {
    chats: Vec<Chat>,
    files: Vec<Value>,
    settings: Value,
    memories: Vec<Value>,
    closed: bool,
    next: u64,
}

impl State {
    fn id(&mut self, kind: &str) -> String {
        self.next += 1;
        format!("{kind}_{}", opaque(self.next))
    }
}

impl Default for State {
    fn default() -> Self {
        let mut state = Self {
            chats: Vec::new(),
            files: Vec::new(),
            settings: json!({
                "instructions": "I cook for two and I have a small kitchen. Use metric units.",
                "tone": "plain",
                "remember": true,
            }),
            memories: Vec::new(),
            closed: false,
            next: 0,
        };
        for (n, (title, question, hours)) in PAST.iter().enumerate() {
            let mut chat = Chat {
                id: state.id("c"),
                title: (*title).to_owned(),
                at: NOW - hours * HOUR,
                mine: true,
                // Two chats were shared before.
                share: matches!(n, 4 | 17).then(|| state.id("s")),
                messages: Vec::new(),
            };
            let model = MODELS[if n % 5 == 3 { 2 } else { 1 }].0;
            chat.ask((state.id("m"), state.id("m")), question, model, Vec::new());
            if n % 3 == 0 {
                let next = NEXT[n / 3 % NEXT.len()];
                chat.ask((state.id("m"), state.id("m")), next, model, Vec::new());
            }
            state.chats.push(chat);
        }
        for (text, from) in [
            ("Cooks for two people on most evenings", 0),
            ("Is allergic to walnuts", 0),
            ("Lives in a flat on the third floor without a lift", 21),
            ("Wants to run 5 km in April", 13),
            ("Writes small scripts in Python for a sports club", 1),
            ("Has a sister who turns forty in March", 6),
        ] {
            let id = state.id("f");
            let chat = &state.chats[from];
            let memory = json!({ "id": id, "text": text, "from": chat.title, "at": chat.at });
            state.memories.push(memory);
        }
        // A guest with an open page. No history lists this chat.
        let mut chat = Chat {
            id: state.id("c"),
            title: "Cups to grams".to_owned(),
            at: NOW - HOUR / 4,
            mine: false,
            share: None,
            messages: Vec::new(),
        };
        let question = "How many grams are in a cup of flour?";
        chat.ask(
            (state.id("m"), state.id("m")),
            question,
            MODELS[1].0,
            Vec::new(),
        );
        state.chats.push(chat);
        state
    }
}

pub struct Assistant;
impl Site for Assistant {
    type State = State;
    const NAME: &'static str = "assistant";
    const PORT: u16 = 8214;
    const ORIGINS: &'static [u16] = &[HELP];
    const FILES: &'static [Static] =
        include!("../../../test-fixtures/api-scan-sites/assistant/files.rs");
    const FAR_FILES: &'static [(u16, Static)] =
        include!("../../../test-fixtures/api-scan-sites/assistant/far-files.rs");
    const PAGES: &'static [Page<State>] = &[
        Page::shell("/c/{id}", "/c/c_7iycgpktan"),
        Page::shell("/share/{id}", "/share/s_e23gkq5yz3"),
        Page::shell("/settings", "/settings"),
        Page::shell("/login", "/login"),
    ];
    const ROUTES: &'static [Route<State>] = &[
        Route::post("/api/session", session)
            .status(200)
            .body(&[("email", "string"), ("password", "string")]),
        Route::get("/api/models", models),
        Route::post("/api/messages", send)
            .status(200)
            .stream()
            .body(&[
                ("text", "string"),
                ("model", "string"),
                ("chat", "?string"),
                ("replaces", "?string"),
                ("files", "[string]"),
            ]),
        Route::post("/api/messages/{id}/retry", retry)
            .status(200)
            .stream()
            .body(&[("model", "string")]),
        Route::post("/api/messages/{id}/stop", stop)
            .status(204)
            .body(&[("length", "integer")]),
        Route::put("/api/messages/{id}/feedback", feedback)
            .body(&[("value", "string"), ("reason", "?string")]),
        Route::post("/api/files", upload).body(&[("file", "file")]),
        Route::get("/api/chats", history)
            .for_user()
            .allows(&["cursor", "q"]),
        Route::delete("/api/chats", wipe).for_user(),
        Route::get("/api/chats/{id}", open).for_user(),
        Route::patch("/api/chats/{id}", rename)
            .for_user()
            .body(&[("title", "string")]),
        Route::delete("/api/chats/{id}", remove).for_user(),
        Route::post("/api/chats/{id}/title", title).status(200),
        Route::post("/api/chats/{id}/share", share).for_user(),
        Route::get("/api/shares/{id}", shared),
        Route::get("/api/prompts", prompts).allows(&["category"]),
        Route::get("/api/prompts/{id}", prompt),
        Route::get("/api/settings", settings).for_user(),
        Route::patch("/api/settings", change).for_user().body(&[
            ("instructions", "?string"),
            ("tone", "?string"),
            ("remember", "?boolean"),
        ]),
        Route::delete("/api/memories/{id}", forget).for_user(),
        Route::delete("/api/account", close)
            .for_user()
            .body(&[("password", "string")]),
        Route::post("/api/account/export", export)
            .for_user()
            .status(202)
            .body(&[("format", "string")]),
        Route::post("/api/voice/transcripts", transcribe)
            .status(200)
            .body(&[("audio", "file"), ("language", "?string")]),
        Route::get("/v1/topics", topics).on(HELP),
        Route::get("/v1/articles/{slug}", article).on(HELP),
        Route::post("/v1/messages", support)
            .on(HELP)
            .body(&[("email", "string"), ("text", "string")]),
    ];
    const KEY: &'static str =
        include_str!("../../../test-fixtures/api-scan-sites/assistant/ground-truth.json");
    const WALK: Option<&'static str> = Some(include_str!(
        "../../../test-fixtures/api-scan-sites/assistant/walk.txt"
    ));

    fn sign_in(user: &str, password: &str) -> (&'static str, String, String, String) {
        let body = json!({ "email": user, "password": password }).to_string();
        ("POST", "/api/session".to_owned(), String::new(), body)
    }
}

type Answer = Result<Value, Fail>;

fn refuse(status: u16, code: &str, message: &str) -> Fail {
    Fail {
        status,
        body: json!({ "error": code, "message": message }),
    }
}

/// Ten letters and digits that only depend on `n`.
fn opaque(n: u64) -> String {
    let mut z = n.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^= z >> 31;
    (0..10)
        .map(|_| {
            let digit = char::from_digit((z % 36) as u32, 36).unwrap_or('0');
            z /= 36;
            digit
        })
        .collect()
}

/// `12,345` out of a count.
fn grouped(count: usize) -> String {
    let digits = count.to_string();
    let mut text = String::new();
    for (n, digit) in digits.chars().enumerate() {
        if n > 0 && (digits.len() - n).is_multiple_of(3) {
            text.push(',');
        }
        text.push(digit);
    }
    text
}

fn words(text: &str) -> impl Iterator<Item = String> {
    text.split(|letter: char| !letter.is_alphanumeric())
        .filter(|word| !word.is_empty())
        .map(str::to_lowercase)
}

/// The topic that shares the most words with a question.
fn topic(question: &str) -> Option<&'static Topic> {
    let asked: Vec<String> = words(question).collect();
    let score = |topic: &Topic| {
        let known = topic.words.split(' ');
        known
            .filter(|word| asked.iter().any(|one| one == word))
            .count()
    };
    // The first of two equal ones wins and `max_by_key` would take the last.
    TOPICS
        .iter()
        .rev()
        .max_by_key(|topic| score(topic))
        .filter(|topic| score(topic) > 0)
}

/// What the assistant says when it has nothing on the subject.
fn open_answer(question: &str, tries: u32) -> String {
    let says = |known: &[&str]| words(question).any(|word| known.contains(&word.as_str()));
    if says(&["thanks", "thank"]) {
        return "You are welcome. Come back when something does not work out.".to_owned();
    }
    if says(&["hello", "hi", "hey"]) {
        return "Hello. I can help with dinner, a packing list, a budget, a cover letter or a Python script. What are you working on?".to_owned();
    }
    let question = question.trim().trim_end_matches(['?', '.', '!']);
    if tries % 2 == 1 {
        return format!(
            "Let me turn it around. What would have to be true so that \"{question}\" is easy?\n\n- You know who decides.\n- You know what it may cost.\n- You know the date by which it has to be done.\n\nThe first one that is not true is where to start."
        );
    }
    format!(
        "I would take \"{question}\" in three steps.\n\n1. **Say what a good result looks like.** One sentence is enough.\n2. **List what is fixed.** Time and money and people decide more than taste.\n3. **Try the smallest version first.** You learn more from one small try than from a long plan.\n\nTell me a little more about your case and I can be specific. Which part is the hardest right now?"
    )
}

/// What the assistant says about a file before it answers.
fn describe(file: &Value) -> String {
    let name = file["name"].as_str().unwrap_or("");
    let size = grouped(file["size"].as_u64().unwrap_or(0) as usize);
    let Some(text) = file["text"].as_str().filter(|text| !text.is_empty()) else {
        return format!(
            "I kept **{name}** with your question. It has {size} bytes. I can only read text files for now.\n\n"
        );
    };
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.iter().take(4).copied();
    let start = match name.ends_with(".csv") {
        true => {
            let mut rows: Vec<String> = start
                .map(|line| format!("| {} |", line.replace(',', " | ")))
                .collect();
            let columns = lines[0].split(',').count();
            rows.insert(1, format!("|{}", "---|".repeat(columns)));
            rows.join("\n")
        }
        false => format!("```text\n{}\n```", start.collect::<Vec<_>>().join("\n")),
    };
    format!(
        "I read **{name}**. It has {} lines and {size} bytes and starts like this.\n\n{start}\n\n",
        grouped(lines.len())
    )
}

/// The stream of an answer: who is who, the text in small pieces and what it took.
fn spoken(chat: &str, question: &Message, answer: &Message, first: bool) -> Value {
    let pace = MODELS
        .iter()
        .find(|model| model.0 == answer.model)
        .map_or(0, |model| model.3);
    let event = |name: &str, data: Value| format!("event: {name}\ndata: {data}\n\n");
    let start = json!({ "chat": chat, "question": question.id, "answer": answer.id, "model": answer.model, "first": first });
    let mut events = vec![json!([260, event("start", start)])];
    let tokens: Vec<&str> = answer.text.split_inclusive(' ').collect();
    events.extend(tokens.chunks(2).enumerate().map(|(n, piece)| {
        // The first words take longer.
        let pause = if n == 0 { pace * 9 } else { pace };
        json!([pause, event("text", json!({ "text": piece.concat() }))])
    }));
    let usage = json!({ "read": words(&question.text).count(), "written": tokens.len() });
    events.push(json!([
        pace,
        event("done", json!({ "finish": "complete", "usage": usage }))
    ]));
    json!(events)
}

/// The model a call names. Some are only for people with an account.
fn model(call: &Call<'_>) -> Result<&'static str, Fail> {
    let (id, _, _, _, closed) = MODELS
        .iter()
        .find(|model| model.0 == call.text("model"))
        .ok_or_else(|| refuse(422, "unknown_model", "There is no such model."))?;
    if *closed && call.user.is_null() {
        return Err(refuse(403, "login_required", "Log in to use this model."));
    }
    Ok(*id)
}

/// A chat of the caller: one of the account or one of a guest.
fn chat<'a>(state: &'a mut State, call: &Call<'_>, id: &str) -> Result<&'a mut Chat, Fail> {
    let mine = !call.user.is_null();
    state
        .chats
        .iter_mut()
        .find(|chat| chat.id == id && chat.mine == mine)
        .ok_or_else(|| refuse(404, "unknown_chat", "This chat is not here any more."))
}

/// The answer a call names with its chat.
fn answer<'a>(state: &'a mut State, call: &Call<'_>) -> Result<(&'a mut Chat, usize), Fail> {
    let (mine, id) = (!call.user.is_null(), call.path("id"));
    state
        .chats
        .iter_mut()
        .filter(|chat| chat.mine == mine)
        .find_map(|chat| {
            let at = chat
                .messages
                .iter()
                .position(|message| message.id == id && !message.model.is_empty())?;
            Some((chat, at))
        })
        .ok_or_else(|| refuse(404, "unknown_message", "This answer is not here any more."))
}

fn session(state: &mut State, call: &mut Call<'_>) -> Answer {
    if state.closed || (call.text("email"), call.text("password")) != (DEMO.0, DEMO.1) {
        return Err(refuse(
            401,
            "bad_credentials",
            "Email or password is wrong.",
        ));
    }
    let token = auth::issue(DEMO.0, "user", DAY_SECONDS);
    Ok(json!({ "token": token, "name": DEMO.2, "email": DEMO.0 }))
}

fn models(_: &mut State, _: &mut Call<'_>) -> Answer {
    let rows = MODELS.map(|(id, name, about, _, account)| {
        json!({ "id": id, "name": name, "about": about, "account": account })
    });
    Ok(json!({ "models": rows, "standard": "balanced" }))
}

fn send(state: &mut State, call: &mut Call<'_>) -> Answer {
    let model = model(call)?;
    let text = call.text("text").trim();
    if text.is_empty() || text.chars().count() > 12_000 {
        return Err(refuse(
            422,
            "bad_text",
            "A message needs a text of up to 12,000 letters.",
        ));
    }
    let wanted = call.fields["files"].as_array().cloned().unwrap_or_default();
    let files: Vec<Value> = state
        .files
        .iter()
        .filter(|file| wanted.contains(&file["id"]))
        .cloned()
        .collect();
    if files.len() != wanted.len() {
        return Err(refuse(
            422,
            "unknown_file",
            "One of the files is gone. Add it again.",
        ));
    }
    let ids = (state.id("m"), state.id("m"));
    let at = NOW + state.next as i64 * 1_000;
    let id = match call.fields["chat"].as_str() {
        Some(id) => id.to_owned(),
        None => {
            let id = state.id("c");
            state.chats.push(Chat {
                id: id.clone(),
                title: "New chat".to_owned(),
                at,
                mine: !call.user.is_null(),
                share: None,
                messages: Vec::new(),
            });
            id
        }
    };
    let chat = chat(state, call, &id)?;
    let first = chat.messages.is_empty();
    if let Some(old) = call.fields["replaces"].as_str() {
        let from = chat
            .messages
            .iter()
            .position(|message| message.id == old && message.model.is_empty())
            .ok_or_else(|| refuse(404, "unknown_message", "This question is gone."))?;
        chat.messages.truncate(from);
    }
    chat.at = at;
    chat.ask(ids, text, model, files);
    match chat.messages.as_slice() {
        [.., question, answer] => Ok(spoken(&id, question, answer, first)),
        _ => Ok(Value::Null),
    }
}

fn retry(state: &mut State, call: &mut Call<'_>) -> Answer {
    let model = model(call)?;
    let (chat, at) = answer(state, call)?;
    chat.messages.truncate(at + 1);
    let tries = chat.messages[at].tries + 1;
    let text = chat.answer(model, tries);
    let answer = &mut chat.messages[at];
    (answer.model, answer.tries, answer.text) = (model, tries, text);
    (answer.stopped, answer.rated) = (false, "none".to_owned());
    let (question, answer) = (&chat.messages[at - 1], &chat.messages[at]);
    Ok(spoken(&chat.id, question, answer, false))
}

/// The page read `length` letters of the answer. The rest was never said.
fn stop(state: &mut State, call: &mut Call<'_>) -> Answer {
    let length = usize::try_from(call.number("length")).unwrap_or(0);
    let (chat, at) = answer(state, call)?;
    let answer = &mut chat.messages[at];
    answer.text = answer.text.chars().take(length).collect();
    answer.stopped = true;
    Ok(Value::Null)
}

fn feedback(state: &mut State, call: &mut Call<'_>) -> Answer {
    let value = call.text("value").to_owned();
    if !matches!(value.as_str(), "up" | "down" | "none") {
        return Err(refuse(422, "bad_value", "The value is up, down or none."));
    }
    let (chat, at) = answer(state, call)?;
    chat.messages[at].rated.clone_from(&value);
    Ok(json!({ "id": call.path("id"), "value": value }))
}

fn upload(state: &mut State, call: &mut Call<'_>) -> Answer {
    let file = &call.fields["file"];
    let size = file["size"].as_u64().unwrap_or(0);
    if size > MAX_FILE {
        return Err(refuse(422, "too_large", "A file can have up to 400 KB."));
    }
    let id = state.id("u");
    let stored = json!({ "id": id, "name": file["filename"], "size": size });
    let mut kept = stored.clone();
    kept["text"] = file["text"].clone();
    state.files.push(kept);
    Ok(stored)
}

fn history(state: &mut State, call: &mut Call<'_>) -> Answer {
    // The cursor is the time of the last chat so that a new one or a deleted one
    // moves nothing.
    let before = call
        .param("cursor")
        .and_then(|cursor| URL_SAFE_NO_PAD.decode(cursor).ok())
        .and_then(|text| String::from_utf8(text).ok()?.parse::<i64>().ok())
        .unwrap_or(i64::MAX);
    let wanted = call.param("q").unwrap_or("").trim().to_lowercase();
    let mut rows: Vec<(&Chat, Option<&str>)> = state
        .chats
        .iter()
        .filter(|chat| chat.mine && chat.at < before)
        .filter_map(|chat| {
            let holds = |text: &str| text.to_lowercase().contains(&wanted);
            let mut asked = chat.messages.iter().filter(|one| one.model.is_empty());
            let found = asked.find(|one| holds(&one.text)).map(|one| &*one.text);
            (found.is_some() || holds(&chat.title)).then_some((chat, found))
        })
        .collect();
    rows.sort_by_key(|(chat, _)| Reverse(chat.at));
    let next = rows
        .get(PAGE)
        .map(|_| URL_SAFE_NO_PAD.encode(rows[PAGE - 1].0.at.to_string()));
    let rows = rows.iter().take(PAGE).map(|(chat, found)| {
        let mut row = json!({ "id": chat.id, "title": chat.title, "at": chat.at });
        if !wanted.is_empty() {
            row["found"] = json!(found);
        }
        row
    });
    Ok(json!({ "chats": rows.collect::<Vec<_>>(), "next": next, "now": NOW }))
}

fn wipe(state: &mut State, _: &mut Call<'_>) -> Answer {
    state.chats.retain(|chat| !chat.mine);
    Ok(Value::Null)
}

fn open(state: &mut State, call: &mut Call<'_>) -> Answer {
    let chat = chat(state, call, call.path("id"))?;
    let messages: Vec<Value> = chat.messages.iter().map(Message::json).collect();
    Ok(
        json!({ "id": chat.id, "title": chat.title, "at": chat.at, "share": chat.share, "messages": messages }),
    )
}

fn rename(state: &mut State, call: &mut Call<'_>) -> Answer {
    let title = call.text("title").trim();
    if title.is_empty() || title.chars().count() > 80 {
        return Err(refuse(422, "bad_title", "A title has 1 to 80 letters."));
    }
    let chat = chat(state, call, call.path("id"))?;
    chat.title = title.to_owned();
    Ok(json!({ "id": chat.id, "title": chat.title, "at": chat.at }))
}

fn remove(state: &mut State, call: &mut Call<'_>) -> Answer {
    let id = chat(state, call, call.path("id"))?.id.clone();
    state.chats.retain(|chat| chat.id != id);
    Ok(Value::Null)
}

/// Names a chat after its first question.
fn title(state: &mut State, call: &mut Call<'_>) -> Answer {
    let chat = chat(state, call, call.path("id"))?;
    let Some(question) = chat.messages.first() else {
        return Err(refuse(409, "empty_chat", "This chat has no question yet."));
    };
    chat.title = match topic(&question.text) {
        Some(topic) => topic.title.to_owned(),
        None => {
            let start: Vec<&str> = question.text.split_whitespace().take(6).collect();
            let start = start.join(" ");
            start.trim_end_matches(['?', '.', '!', ',']).to_owned()
        }
    };
    Ok(json!({ "id": chat.id, "title": chat.title }))
}

fn share(state: &mut State, call: &mut Call<'_>) -> Answer {
    let fresh = state.id("s");
    let chat = chat(state, call, call.path("id"))?;
    let share = chat.share.get_or_insert(fresh);
    Ok(json!({ "share": share, "chat": chat.id }))
}

/// A shared chat as everybody with the link sees it.
fn shared(state: &mut State, call: &mut Call<'_>) -> Answer {
    let chat = state
        .chats
        .iter()
        .find(|chat| chat.share.as_deref() == Some(call.path("id")))
        .ok_or_else(|| refuse(404, "unknown_share", "This chat is no longer shared."))?;
    // The files stay with the account.
    let said = chat.messages.iter().map(|message| {
        let role = if message.model.is_empty() {
            "user"
        } else {
            "assistant"
        };
        json!({ "role": role, "text": message.text })
    });
    Ok(json!({ "title": chat.title, "at": chat.at, "messages": said.collect::<Vec<_>>() }))
}

fn prompts(_: &mut State, call: &mut Call<'_>) -> Answer {
    let wanted = call.param("category");
    let mut categories: Vec<&str> = PROMPTS.iter().map(|prompt| prompt.0).collect();
    categories.dedup();
    let rows = PROMPTS.iter().enumerate();
    let rows = rows
        .filter(|(_, prompt)| wanted.is_none_or(|wanted| prompt.0 == wanted))
        .map(|(n, (category, title, about, _))| {
            json!({ "id": format!("p{}", 101 + n), "category": category, "title": title, "about": about })
        });
    Ok(json!({ "categories": categories, "prompts": rows.collect::<Vec<_>>() }))
}

fn prompt(_: &mut State, call: &mut Call<'_>) -> Answer {
    let id = call.path("id");
    let at = id
        .strip_prefix('p')
        .and_then(|number| number.parse::<usize>().ok()?.checked_sub(101))
        .filter(|at| *at < PROMPTS.len())
        .ok_or_else(|| refuse(404, "unknown_prompt", "This prompt is gone."))?;
    let (category, title, about, text) = PROMPTS[at];
    Ok(json!({ "id": id, "category": category, "title": title, "about": about, "text": text }))
}

fn settings(state: &mut State, _: &mut Call<'_>) -> Answer {
    let mut all = state.settings.clone();
    all["memories"] = json!(state.memories);
    Ok(all)
}

fn change(state: &mut State, call: &mut Call<'_>) -> Answer {
    if call.text("instructions").chars().count() > 1_500 {
        return Err(refuse(
            422,
            "too_long",
            "Keep the instructions below 1,500 letters.",
        ));
    }
    let tone = call.fields["tone"].as_str();
    if tone.is_some_and(|tone| !matches!(tone, "plain" | "warm" | "brief")) {
        return Err(refuse(422, "bad_tone", "There is no such tone."));
    }
    for name in ["instructions", "tone", "remember"] {
        if !call.fields[name].is_null() {
            state.settings[name] = call.fields[name].clone();
        }
    }
    settings(state, call)
}

fn forget(state: &mut State, call: &mut Call<'_>) -> Answer {
    let before = state.memories.len();
    state
        .memories
        .retain(|memory| memory["id"] != call.path("id"));
    match state.memories.len() < before {
        true => Ok(Value::Null),
        false => Err(Fail::not_found(call.path("id"))),
    }
}

fn close(state: &mut State, call: &mut Call<'_>) -> Answer {
    if call.text("password") != DEMO.1 {
        return Err(refuse(403, "bad_password", "The password is wrong."));
    }
    state.chats.retain(|chat| !chat.mine);
    state.memories.clear();
    state.closed = true;
    Ok(Value::Null)
}

fn export(state: &mut State, call: &mut Call<'_>) -> Answer {
    if !matches!(call.text("format"), "markdown" | "json") {
        return Err(refuse(422, "bad_format", "Choose markdown or json."));
    }
    let chats = state.chats.iter().filter(|chat| chat.mine).count();
    Ok(json!({ "id": state.id("x"), "status": "queued", "chats": chats }))
}

fn transcribe(_: &mut State, call: &mut Call<'_>) -> Answer {
    let language = call.fields["language"].as_str().unwrap_or("en");
    Ok(json!({ "text": "What can I cook tonight with a lemon?", "language": language }))
}

fn topics(_: &mut State, _: &mut Call<'_>) -> Answer {
    let rows = ARTICLES
        .map(|(slug, title, about, _)| json!({ "slug": slug, "title": title, "about": about }));
    Ok(json!({ "topics": rows, "answersIn": "one working day" }))
}

fn article(state: &mut State, call: &mut Call<'_>) -> Answer {
    let slug = call.path("slug");
    let (_, title, _, text) = ARTICLES
        .iter()
        .find(|article| article.0 == slug)
        .ok_or_else(|| refuse(404, "unknown_article", "This article has moved."))?;
    let mut answer = json!({ "slug": slug, "title": title, "text": text });
    if let Some(share) = state.chats.iter().find_map(|chat| chat.share.as_ref())
        && slug == "share-a-chat"
    {
        answer["link"] = json!({ "label": "See a shared chat", "path": format!("/share/{share}") });
    }
    Ok(answer)
}

fn support(state: &mut State, call: &mut Call<'_>) -> Answer {
    if !call.text("email").contains('@') {
        return Err(refuse(422, "bad_email", "Enter an email address."));
    }
    if call.text("text").trim().is_empty() {
        return Err(refuse(422, "bad_text", "Write a few words."));
    }
    state.next += 1;
    Ok(json!({ "ticket": format!("H-{}", 4_000 + state.next), "answersIn": "one working day" }))
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::{
        http::Response,
        site::testkit::{self, body},
        truth,
    };

    fn call(
        state: &Mutex<State>,
        method: &str,
        target: &str,
        signed: bool,
        fields: Value,
    ) -> Response {
        let headers = match signed {
            true => Assistant::credentials(DEMO.0, "user", (method, target, "")),
            false => String::new(),
        };
        let text = match fields {
            Value::Null => String::new(),
            fields => fields.to_string(),
        };
        testkit::call::<Assistant>(state, method, target, None, &headers, &text)
    }

    /// The names and the data of the events of a stream.
    fn events(response: &Response) -> Vec<(String, Value)> {
        let read = |text: &str| {
            let (name, data) = text.strip_prefix("event: ")?.split_once("\ndata: ")?;
            Some((name.to_owned(), serde_json::from_str(data.trim()).ok()?))
        };
        let all = response.events.iter();
        all.map(|(_, text)| read(text).expect("an event")).collect()
    }

    fn said(events: &[(String, Value)]) -> String {
        let texts = events.iter().filter(|(name, _)| name == "text");
        texts
            .filter_map(|(_, data)| data["text"].as_str())
            .collect()
    }

    fn ask(text: &str, model: &str) -> Value {
        json!({ "text": text, "model": model, "files": [] })
    }

    #[test]
    fn the_key_agrees_with_the_copy() {
        truth::check::<Assistant>(Assistant::KEY)
            .unwrap_or_else(|problems| panic!("{problems:#?}"));
    }

    #[test]
    fn an_answer_comes_in_small_pieces_between_a_start_and_a_done() {
        let state = Mutex::new(State::default());
        let question = ask("What can I cook with a lemon and pasta?", "compact");
        let first = call(&state, "POST", "/api/messages", false, question.clone());
        assert_eq!(first.status, 200);
        assert!(first.content_type.starts_with("text/event-stream"));
        let first = events(&first);
        assert_eq!(first[0].0, "start");
        assert_eq!(first.last().expect("an end").0, "done");
        let pieces = &first[1..first.len() - 1];
        assert!(pieces.len() > 5);
        assert!(pieces.iter().all(|(name, _)| name == "text"));
        assert!(
            said(&first).starts_with("Here is a lemon pasta"),
            "{}",
            said(&first)
        );
        assert!(!said(&first).contains("### Do this"));
        // The same question gets the same words and a new chat.
        let second = events(&call(&state, "POST", "/api/messages", false, question));
        assert_eq!(said(&first), said(&second));
        assert_ne!(first[0].1["chat"], second[0].1["chat"]);
        let longer = ask("What can I cook with a lemon and pasta?", "balanced");
        let longer = events(&call(&state, "POST", "/api/messages", false, longer));
        assert!(said(&longer).contains("### Do this"));
    }

    #[test]
    fn a_guest_has_no_history_and_not_every_model() {
        let state = Mutex::new(State::default());
        assert_eq!(
            call(&state, "GET", "/api/chats", false, Value::Null).status,
            401
        );
        let deep = ask("Why is the sky blue?", "deep");
        let refused = call(&state, "POST", "/api/messages", false, deep.clone());
        assert_eq!(
            (refused.status, body(&refused)["error"].as_str()),
            (403, Some("login_required"))
        );
        assert_eq!(
            call(&state, "POST", "/api/messages", true, deep).status,
            200
        );
        // A guest does not reach a chat of the account by its id.
        let theirs =
            json!({ "text": "And then?", "model": "compact", "chat": "c_7iycgpktan", "files": [] });
        assert_eq!(
            call(&state, "POST", "/api/messages", false, theirs).status,
            404
        );
    }

    #[test]
    fn a_stopped_answer_keeps_what_arrived_and_a_retry_writes_another_one() {
        let state = Mutex::new(State::default());
        let start = call(
            &state,
            "POST",
            "/api/messages",
            true,
            ask("Which bread is easy to bake?", "balanced"),
        );
        let (first, ids) = (said(&events(&start)), events(&start)[0].1.clone());
        let id = |name: &str| ids[name].as_str().expect("an id").to_owned();
        let last = || {
            let chat = call(
                &state,
                "GET",
                &format!("/api/chats/{}", id("chat")),
                true,
                Value::Null,
            );
            body(&chat)["messages"][1].clone()
        };
        let stop = format!("/api/messages/{}/stop", id("answer"));
        assert_eq!(
            call(&state, "POST", &stop, true, json!({ "length": 17 })).status,
            204
        );
        assert_eq!(
            (last()["text"].as_str(), last()["stopped"].as_bool()),
            (Some(&first[..17]), Some(true))
        );
        let retry = format!("/api/messages/{}/retry", id("answer"));
        let again = events(&call(
            &state,
            "POST",
            &retry,
            true,
            json!({ "model": "balanced" }),
        ));
        assert_ne!(said(&again), first);
        assert_eq!(
            (last()["text"].as_str(), last()["stopped"].as_bool()),
            (Some(&*said(&again)), Some(false))
        );
    }

    #[test]
    fn the_history_goes_on_where_it_ended_when_a_chat_was_deleted_meanwhile() {
        let state = Mutex::new(State::default());
        let page = |more: &str| {
            body(&call(
                &state,
                "GET",
                &format!("/api/chats{more}"),
                true,
                Value::Null,
            ))
        };
        let ids = |page: &Value| -> Vec<String> {
            let rows = page["chats"].as_array().expect("rows").iter();
            rows.filter_map(|row| row["id"].as_str().map(str::to_owned))
                .collect()
        };
        let first = page("");
        assert_eq!(ids(&first).len(), PAGE);
        let gone = format!("/api/chats/{}", ids(&first)[3]);
        assert_eq!(call(&state, "DELETE", &gone, true, Value::Null).status, 204);
        let cursor = first["next"].as_str().expect("a cursor");
        let second = page(&format!("?cursor={cursor}"));
        assert_eq!(ids(&second).len(), PAST.len() - PAGE);
        assert!(second["next"].is_null());
        assert!(ids(&second).iter().all(|id| !ids(&first).contains(id)));
        assert_eq!(ids(&page("?q=PASTA")).len(), 1);
    }

    #[test]
    fn a_shared_chat_is_open_to_everybody_until_it_is_deleted() {
        let state = Mutex::new(State::default());
        let chat = "/api/chats/c_7iycgpktan";
        let made = call(&state, "POST", &format!("{chat}/share"), true, Value::Null);
        let link = format!(
            "/api/shares/{}",
            body(&made)["share"].as_str().expect("a link")
        );
        let page = call(&state, "GET", &link, false, Value::Null);
        assert_eq!(
            (page.status, body(&page)["title"].as_str()),
            (200, Some(PAST[0].0))
        );
        let once_more = call(&state, "POST", &format!("{chat}/share"), true, Value::Null);
        assert_eq!(body(&once_more)["share"], body(&made)["share"]);
        call(&state, "DELETE", chat, true, Value::Null);
        assert_eq!(call(&state, "GET", &link, false, Value::Null).status, 404);
    }

    #[test]
    fn every_old_question_and_every_prompt_has_an_answer_of_its_own() {
        let old = PAST.iter().map(|chat| chat.1);
        for question in old.chain(PROMPTS.iter().map(|prompt| prompt.3)) {
            assert!(topic(question).is_some(), "{question}");
        }
        // What the assistant offers by itself leads somewhere too.
        for (offer, title) in [
            ("dinner", "Lemon pasta in twenty minutes"),
            ("a packing list", "Packing list for the mountains"),
            ("a budget", "A budget that you will keep"),
            ("a cover letter", "A short cover letter"),
            ("a Python script", "Add up a column with Python"),
            ("a spreadsheet formula", "Look up a value in a sheet"),
        ] {
            assert_eq!(topic(offer).map(|topic| topic.title), Some(title));
        }
    }

    #[test]
    fn an_answer_about_a_file_shows_how_it_starts() {
        let state = Mutex::new(State::default());
        let part = "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"guests.csv\"\r\nContent-Type: text/csv\r\n\r\nname,seats\nMira,2\nTomas,4\r\n--b--\r\n";
        let headers = "Content-Type: multipart/form-data; boundary=b\r\n";
        let stored = testkit::call::<Assistant>(&state, "POST", "/api/files", None, headers, part);
        assert_eq!(
            (stored.status, &body(&stored)["name"]),
            (201, &json!("guests.csv"))
        );
        let question = json!({ "text": "What is in here?", "model": "compact", "files": [body(&stored)["id"]] });
        let answer = said(&events(&call(
            &state,
            "POST",
            "/api/messages",
            false,
            question,
        )));
        assert!(answer.contains("It has 3 lines"), "{answer}");
        assert!(
            answer.contains("| name | seats |\n|---|---|\n| Mira | 2 |"),
            "{answer}"
        );
    }
}
