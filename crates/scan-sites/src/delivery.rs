//! The delivery copy: food from places nearby. Its pages talk to three small services on
//! origins of their own: the catalog, the orders and the tracking. A page learns their
//! addresses from its runtime settings. A menu comes as MessagePack.

use serde_json::{Value, json};

use crate::{
    auth,
    site::{Call, Fail, Page, Route, Site, Static, cut},
};

/// The ports of the services.
const CATALOG: u16 = 8221;
const ORDERS: u16 = 8222;
const TRACKING: u16 = 8223;

/// The one account: email, password, name.
const DEMO: (&str, &str, &str) = ("demo@example.test", "demo-pass", "Robin Demo");

/// How long a sign in holds.
const SESSION_SECONDS: i64 = 7 * 24 * 3_600;

/// The clock of the copy: 2026-12-04T18:20:00Z. It stands still so that every run sees the
/// same evening.
const NOW: i64 = 1_796_408_400_000;

const MINUTE: i64 = 60_000;
const DAY: i64 = 24 * 60 * MINUTE;

/// Money is counted in cents. From this much on a place brings the food for free.
const FREE_FROM: i64 = 3_500;

/// The order of the demo account that is on its way.
const LIVE: &str = "R7KQ2M";

/// Id and name of the parts of the town.
const AREAS: [(&str, &str); 4] = [
    ("old-harbor", "Old Harbor"),
    ("mill-quarter", "Mill Quarter"),
    ("linden-hill", "Linden Hill"),
    ("north-bank", "North Bank"),
];

/// A street and its place in `AREAS`.
const STREETS: [(&str, usize); 16] = [
    ("Lantern Street", 0),
    ("Harbor Walk", 0),
    ("Ferry Road", 0),
    ("Cooper Row", 0),
    ("Old Mill Road", 1),
    ("Weaver Square", 1),
    ("Tanner Alley", 1),
    ("Kiln Street", 1),
    ("Linden Avenue", 2),
    ("Orchard Rise", 2),
    ("Maple Terrace", 2),
    ("Quince Lane", 2),
    ("Northgate", 3),
    ("Saltmarsh Road", 3),
    ("Bellfounder Street", 3),
    ("Pepper Court", 3),
];

/// Id, name and picture of the kitchens. Each one has four places in `PLACES`.
const KITCHENS: [(&str, &str, &str); 9] = [
    ("pizza", "Pizza", "pizza"),
    ("burgers", "Burgers", "burger"),
    ("noodles", "Noodles", "ramen"),
    ("sushi", "Sushi", "rolls"),
    ("tacos", "Tacos", "tacos"),
    ("curry", "Curry", "curry"),
    ("bowls", "Bowls", "bowl"),
    ("grill", "Grill", "skewers"),
    ("bakery", "Bakery", "donuts"),
];

struct Place {
    name: &'static str,
    rating: f64,
    reviews: i64,
    minutes: i64,
    fee: i64,
    minimum: i64,
    /// When a closed place opens again. Empty while it is open.
    opens: &'static str,
}

const fn place(
    name: &'static str,
    rating: f64,
    reviews: i64,
    minutes: i64,
    fee: i64,
    minimum: i64,
    opens: &'static str,
) -> Place {
    Place {
        name,
        rating,
        reviews,
        minutes,
        fee,
        minimum,
        opens,
    }
}

/// Four places of each kitchen in the order of `KITCHENS`.
const PLACES: [Place; 36] = [
    place("Fornello Corner", 4.8, 1_284, 25, 190, 1_200, ""),
    place("Slice Parade", 4.3, 612, 20, 0, 1_000, ""),
    place("Nonna Perla", 4.6, 938, 35, 290, 1_500, ""),
    place("Blistered Crust", 4.1, 207, 30, 150, 1_200, "19:00"),
    place("Patty Yard", 4.5, 1_460, 20, 190, 1_000, ""),
    place("The Smash Window", 4.7, 2_035, 25, 250, 1_200, ""),
    place("Bun and Gherkin", 4.2, 344, 30, 0, 1_500, ""),
    place("Double Deck Diner", 3.9, 518, 40, 190, 1_000, ""),
    place("Noodle Attic", 4.9, 1_722, 30, 290, 1_500, ""),
    place("Broth Lantern", 4.6, 805, 35, 190, 1_200, ""),
    place("Lucky Ladle", 4.4, 466, 25, 0, 1_200, ""),
    place("Slurp Station", 4.0, 193, 20, 150, 1_000, "18:45"),
    place("Paper Crane Sushi", 4.8, 1_103, 40, 390, 2_000, ""),
    place("Tide and Rice", 4.5, 672, 35, 290, 1_800, ""),
    place("Maki Drawer", 4.3, 389, 30, 190, 1_500, ""),
    place("Little Wasabi", 4.1, 254, 45, 0, 2_000, ""),
    place("Taco Verano", 4.7, 1_518, 20, 150, 1_000, ""),
    place("Casa Tomillo", 4.6, 726, 30, 190, 1_200, ""),
    place("Corn and Lime", 4.4, 431, 25, 0, 1_200, ""),
    place("La Mesa Azul", 4.0, 168, 35, 250, 1_500, "19:30"),
    place("Saffron Kettle", 4.8, 1_377, 35, 190, 1_500, ""),
    place("Clay Pot Kitchen", 4.5, 594, 40, 0, 1_500, ""),
    place("Cardamom Row", 4.3, 322, 30, 250, 1_200, ""),
    place("Tamarind House", 4.7, 883, 45, 290, 1_800, ""),
    place("Greenhouse Bowls", 4.6, 1_049, 20, 190, 1_000, ""),
    place("Leaf and Grain", 4.4, 507, 25, 150, 1_200, ""),
    place("Root Cellar", 4.2, 276, 30, 0, 1_200, ""),
    place("Sunny Side Salads", 4.5, 641, 15, 190, 1_000, ""),
    place("Charcoal Lane", 4.7, 912, 45, 390, 2_000, ""),
    place("Skewer Social", 4.4, 458, 35, 250, 1_500, ""),
    place("Ember Yard", 4.6, 1_166, 40, 290, 1_800, ""),
    place("Smoke and Thyme", 4.1, 235, 50, 0, 2_000, "19:00"),
    place("Butter Week", 4.9, 1_594, 20, 190, 800, ""),
    place("Crumb Theory", 4.7, 748, 25, 150, 800, ""),
    place("Morning Oven", 4.3, 362, 30, 0, 1_000, ""),
    place("Sugar Loft", 4.5, 583, 35, 250, 1_000, ""),
];

/// The dishes of each kitchen in the order of `KITCHENS` and then the drinks that go with
/// all. A line is section, name, text, price, picture and marks: `v` has no meat, `h` is
/// hot, `p` is popular.
const MENUS: [&str; 10] = [
    "
        Pizza | Margherita | Crushed tomatoes with mozzarella and basil | 1090 | pizza | vp
        Pizza | Salami Piccante | Spicy salami with chili honey | 1350 | pepperoni | hp
        Pizza | Funghi | Roasted mushrooms on garlic cream | 1290 | mushroom | v
        Pizza | Verde | Spinach and artichokes with green olives | 1320 | greens | v
        Pizza | Quattro Formaggi | Four cheeses and a little black pepper | 1380 | cheese | v
        Pizza | Diavola | Hot sausage with red onions and peppers | 1420 | pepperoni | h
        Pizza | Prosciutto | Cured ham with rocket and parmesan | 1490 | ham |
        Starters | Garlic Flatbread | Straight from the oven with herb butter | 590 | flatbread | v
        Starters | Tomato Soup | Slow roasted tomatoes with cream | 640 | soup | v
        Starters | Rocket Salad | Rocket with egg and tomatoes | 780 | bowl | v
        Desserts | Strawberry Tiramisu | Berries and mascarpone in layers | 650 | cake | vp
        Desserts | Almond Cookies | Soft cookies with dark chocolate | 480 | cookies | v",
    "
        Burgers | Classic Smash | Beef patty with cheddar and house sauce | 990 | burger | p
        Burgers | Smoky Stack | Two patties with bacon jam and onions | 1340 | double | p
        Burgers | Crispy Chicken | Buttermilk chicken with slaw | 1190 | chicken |
        Burgers | Field Burger | Mushroom and bean patty with herb mayo | 1090 | veggie | v
        Burgers | Blue Cheese Melt | Beef patty with blue cheese and pear | 1290 | burger |
        Burgers | Firebird | Hot chicken with pickled chili | 1240 | chicken | h
        Sides | Skin on Fries | Sea salt and a dip of your choice | 420 | fries | vp
        Sides | Sweet Potato Fries | With smoked paprika | 490 | fries | v
        Sides | Onion Rings | Eight rings in a light batter | 460 | rings | v
        Sides | Garden Salad | Leaves with cucumber and tomato | 580 | bowl | v
        Desserts | Chocolate Cookies | Baked today with a little sea salt | 450 | cookies | v
        Desserts | Glazed Donuts | Three small donuts | 520 | donuts | v",
    "
        Ramen | Tonkotsu Ramen | Creamy pork broth with soft egg and nori | 1390 | ramen | p
        Ramen | Miso Ramen | Miso broth with corn and butter | 1290 | ramen | p
        Ramen | Garden Ramen | Kelp broth with greens and tofu | 1240 | green-ramen | v
        Ramen | Fire Ramen | Chili oil and minced pork | 1350 | red-ramen | h
        From the wok | Pad Thai | Rice noodles with peanuts and lime | 1190 | noodles | p
        From the wok | Sesame Udon | Thick noodles with greens and sesame | 1120 | noodles | v
        From the wok | Pepper Beef Noodles | Beef strips with black pepper | 1380 | noodles |
        Small plates | Pork Dumplings | Six steamed dumplings with vinegar | 690 | dumplings | p
        Small plates | Leek Dumplings | Six dumplings with leek and tofu | 660 | dumplings | v
        Small plates | Cucumber Salad | Smashed cucumber with garlic | 480 | bowl | v
        Small plates | Coconut Soup | Lemongrass with mushrooms | 720 | soup | v",
    "
        Rolls | Salmon Avocado Roll | Salmon and avocado with sesame | 890 | rolls | p
        Rolls | Spicy Tuna Roll | Tuna with chili mayo | 940 | tuna | hp
        Rolls | Cucumber Roll | Cucumber and toasted sesame | 590 | green-rolls | v
        Rolls | Crunchy Shrimp Roll | Fried shrimp with cucumber | 990 | rolls |
        Rolls | Avocado Roll | Ripe avocado and shiso | 640 | green-rolls | v
        Nigiri | Salmon Nigiri | Two pieces with fresh wasabi | 620 | nigiri | p
        Nigiri | Tuna Nigiri | Two pieces of lean tuna | 680 | tuna-nigiri |
        Nigiri | Omelet Nigiri | Sweet egg on warm rice | 520 | egg-nigiri | v
        Sets | Evening Set | Six nigiri and one roll | 2190 | nigiri | p
        Sets | Garden Set | Three rolls without fish | 1690 | green-rolls | v
        Warm | Miso Soup | Tofu with spring onions | 420 | soup | v
        Warm | Gyoza | Five pan fried dumplings | 670 | dumplings |",
    "
        Tacos | Taco al Pastor | Roasted pork with pineapple | 920 | tacos | p
        Tacos | Fish Taco | Crispy cod with cabbage and lime | 990 | fish-tacos | p
        Tacos | Mushroom Taco | Oyster mushrooms with salsa verde | 880 | green-tacos | v
        Tacos | Birria Taco | Slow beef with its own broth | 1090 | tacos | h
        Tacos | Bean Taco | Black beans with feta and corn | 820 | green-tacos | v
        Burritos | Chicken Burrito | Rice and beans with grilled chicken | 1140 | burrito | p
        Burritos | Veggie Burrito | Peppers and corn with guacamole | 1060 | burrito | v
        Burritos | Burrito Bowl | Everything but the wrap | 1120 | bowl |
        Sides | Chips and Guacamole | Made fresh every hour | 640 | guacamole | vp
        Sides | Grilled Corn | Lime and chili butter | 450 | corn | v
        Desserts | Churros | Six pieces with warm chocolate | 560 | churros | v",
    "
        Curries | Butter Chicken | Tomato and cream with fenugreek | 1290 | curry | p
        Curries | Chickpea Masala | Chickpeas in onion and ginger | 1090 | curry | vp
        Curries | Spinach Paneer | Soft cheese in spinach | 1160 | green-curry | v
        Curries | Lamb Vindaloo | Lamb with vinegar and chili | 1420 | red-curry | h
        Curries | Coconut Fish Curry | White fish with curry leaves | 1380 | yellow-curry |
        Curries | Black Dal | Lentils that cooked all night | 980 | red-curry | v
        Clay oven | Garlic Naan | Butter and fresh garlic | 350 | flatbread | vp
        Clay oven | Chicken Tikka | Yogurt and smoked chili | 1190 | skewers | h
        Starters | Samosas | Two pieces with potato and peas | 490 | samosas | v
        Starters | Lentil Soup | Red lentils with lemon | 560 | soup | v
        Desserts | Mango Kulfi | Frozen milk with mango | 480 | ice | v",
    "
        Bowls | Harvest Bowl | Roasted pumpkin with farro and kale | 1190 | bowl | vp
        Bowls | Salmon Poke | Salmon with rice and mango | 1390 | poke | p
        Bowls | Falafel Bowl | Falafel with hummus and pickles | 1140 | falafel | v
        Bowls | Chicken Caesar | Grilled chicken with parmesan | 1240 | bowl |
        Bowls | Rainbow Bowl | Seven vegetables with peanut sauce | 1160 | poke | v
        Bowls | Warm Lentil Bowl | Lentils with beetroot and feta | 1090 | falafel | v
        Soups | Pumpkin Soup | Ginger and coconut milk | 690 | soup | v
        Soups | Green Pea Soup | Mint and a spoon of yogurt | 660 | green-soup | v
        Sweet | Yogurt with Berries | Honey and toasted oats | 590 | yogurt | v
        Sweet | Berry Sponge | Light cake with cream and berry jam | 440 | cake | v",
    "
        From the grill | Mixed Skewers | Chicken and beef with peppers | 1590 | skewers | p
        From the grill | Flank Steak | Sliced with chimichurri | 1890 | steak | p
        From the grill | Half Chicken | Lemon and thyme | 1490 | roast |
        From the grill | Lamb Chops | Three chops with rosemary | 2090 | steak |
        From the grill | Halloumi Skewers | Grilled cheese with zucchini | 1290 | veggie-skewers | v
        From the grill | Fire Wings | Eight wings with hot glaze | 1090 | roast | h
        Sides | Herb Fries | Rosemary and sea salt | 490 | fries | v
        Sides | Grilled Corn | Smoked butter | 450 | corn | v
        Sides | Tomato Salad | Red onion and sumac | 590 | bowl | v
        Sides | Flatbread | Brushed with olive oil | 320 | flatbread | v
        Desserts | Mango Sorbet | Three scoops with mint | 540 | ice | v",
    "
        Pastry | Butter Croissant | Baked every two hours | 340 | croissant | vp
        Pastry | Cinnamon Roll | Soft dough with brown sugar | 420 | rolls-sweet | vp
        Pastry | Almond Croissant | Filled with almond cream | 450 | croissant | v
        Pastry | Glazed Donuts | Three donuts and three colors | 590 | donuts | v
        Cakes | Strawberry Cake | Vanilla sponge with fresh cream | 580 | cake | vp
        Cakes | Layer Cake | Berry jam and vanilla cream | 560 | cake | v
        Cakes | Oat Cookies | Rolled oats and dark chocolate | 490 | cookies | v
        Breakfast | Pancakes | Maple syrup and salted butter | 890 | pancakes | vp
        Breakfast | Yogurt with Granola | Honey and seasonal fruit | 690 | yogurt | v
        Breakfast | Berry Pancakes | Blueberries and warm syrup | 720 | pancakes | v",
    "
        Drinks | Lemon Iced Tea | Brewed here and not too sweet | 350 | tea | v
        Drinks | Ginger Lemonade | Fresh ginger with mint | 380 | lemonade | v
        Drinks | Sparkling Water | Cold and plain | 260 | water | v
        Drinks | Flat White | Two shots with steamed milk | 390 | coffee | v",
];

/// What the dishes offer: the main ones in the order of `MENUS` and then the small and the
/// sweet ones of any kitchen. A line is a group with the price of each item. A person picks
/// one item of each group and any number of extras.
const OPTIONS: [&str; 12] = [
    "Size: 26 cm 0, 32 cm 350, 40 cm 700
     Extras: Mozzarella 150, Olives 100, Rocket 120, Chili oil 50",
    "Side: No side 0, Fries 290, Sweet potato fries 350
     Extras: Cheddar 100, Bacon 180, Fried egg 130, Pickles 50",
    "Size: Regular 0, Large 300
     Heat: Mild 0, Medium 0, Hot 0
     Extras: Soft egg 150, More noodles 200, Bean sprouts 80",
    "Size: Regular 0, Double 750
     Extras: Soy sauce 40, Ginger 60, Fresh wasabi 90",
    "Salsa: Green 0, Red 0, Smoky 0
     Extras: Guacamole 180, Sour cream 90, Pickled onions 60, Cheese 100",
    "Heat: Mild 0, Medium 0, Hot 0
     Extras: Basmati rice 250, Raita 150, Mango chutney 120",
    "Size: Regular 0, Large 250
     Dressing: Sesame 0, Lemon 0, Yogurt 0
     Extras: Avocado 180, Feta 150, Boiled egg 130",
    "Sauce: Garlic 0, Pepper 0, Chimichurri 0
     Extras: Grilled peppers 180, Flatbread 220, Lemon 40",
    "How many: One 0, Two 320, Box of four 880
     Extras: Whipped cream 80, Berry jam 90, Candles 50",
    "Size: 330 ml 0, 500 ml 120",
    "Portion: Regular 0, Large 220
     Extras: Bread 120, Herb butter 80, Lemon 40",
    "Portion: For one 0, To share 390
     Extras: Whipped cream 80, Berry jam 90, Honey 60",
];

struct Dish {
    section: &'static str,
    name: &'static str,
    text: &'static str,
    price: i64,
    art: &'static str,
    marks: &'static str,
}

/// The dishes of a list of `MENUS`.
fn dishes(list: usize) -> Vec<Dish> {
    let read = |line: &'static str| {
        let mut cells = line.split('|').map(str::trim);
        Some(Dish {
            section: cells.next()?,
            name: cells.next()?,
            text: cells.next()?,
            price: cells.next()?.parse().ok()?,
            art: cells.next()?,
            marks: cells.next()?,
        })
    };
    MENUS[list].lines().filter_map(read).collect()
}

struct Group {
    name: &'static str,
    many: bool,
    items: Vec<(&'static str, i64)>,
}

/// The groups of a list of `OPTIONS`.
fn groups(list: usize) -> Vec<Group> {
    let item = |item: &'static str| {
        let (name, price) = item.trim().rsplit_once(' ')?;
        Some((name, price.parse().ok()?))
    };
    let read = |line: &'static str| {
        let (name, items) = line.trim().split_once(": ")?;
        Some(Group {
            name,
            many: name == "Extras",
            items: items.split(',').filter_map(item).collect(),
        })
    };
    OPTIONS[list].lines().filter_map(read).collect()
}

/// Who wrote a review and what about.
const GUESTS: [&str; 11] = [
    "Mara T.", "Jonas P.", "Ines K.", "Oskar V.", "Lina B.", "Teo M.", "Hanna R.", "Milo S.",
    "Freya D.", "Anton L.", "Selma W.",
];
const WORDS: [(&str, i64); 16] = [
    (
        "Still hot when it came. The portions are generous and nothing leaked.",
        5,
    ),
    ("Our Friday order for two years now. Never let us down.", 5),
    (
        "Great food. The rider had to ring twice because the bell is broken.",
        4,
    ),
    ("Tasty but the box was a bit crushed on one side.", 4),
    (
        "They forgot the extra sauce. A refund came within minutes.",
        3,
    ),
    (
        "The best in this part of town. Try the first dish on the menu.",
        5,
    ),
    ("Good value. I wish they had more dishes without meat.", 4),
    (
        "Took fifteen minutes longer than the page said. The food was fine.",
        3,
    ),
    ("My kids asked for it again the next day.", 5),
    ("Fresh and simple. Packed with real care.", 5),
    ("A little too salty for me this time.", 3),
    ("Came early and the rider was very kind.", 5),
    ("Half an hour late. Support gave me a voucher.", 2),
    (
        "Everything as I ordered it. The note to the kitchen worked.",
        5,
    ),
    ("Nice flavors and a very small dessert.", 4),
    (
        "I order here when guests come over. They always ask for the name.",
        5,
    ),
];

struct Line {
    id: u32,
    dish: String,
    quantity: i64,
    choices: Vec<String>,
    note: String,
}

struct Basket {
    id: String,
    place: usize,
    lines: Vec<Line>,
    voucher: Option<usize>,
}

struct Order {
    id: String,
    place: usize,
    at: i64,
    address: String,
    lines: Vec<Line>,
    total: i64,
    /// How often somebody looked at the trip. `None` once the food was delivered.
    looks: Option<u32>,
    /// The start and the end of the time somebody chose. `None` as soon as we can.
    window: Option<[i64; 2]>,
}

/// Everything a run can change. Fresh data is the same for every run.
pub struct State {
    baskets: Vec<Basket>,
    orders: Vec<Order>,
    addresses: Vec<Value>,
    /// The key of each payment and the order it made.
    paid: Vec<(String, String)>,
    /// Counts the ids that were handed out.
    next: u32,
    closed: bool,
}

impl Default for State {
    fn default() -> Self {
        let order = |n: usize| {
            let place = [0, 8, 20, 5, 32, 16, 1, 25][n % 8];
            let menu = own(place);
            let line = |step: usize| {
                let dish_id = dish_id(place, menu[(n / 8 * 2 + step * 3) % menu.len()].0);
                Line {
                    id: step as u32 + 1,
                    quantity: 1 + ((n + step) % 3 == 2) as i64,
                    choices: first_choices(&dish_id),
                    dish: dish_id,
                    note: String::new(),
                }
            };
            let basket = Basket {
                id: code(900 + n as u64, 6),
                place,
                lines: (0..1 + (n + 1) % 3).map(line).collect(),
                voucher: None,
            };
            let mut order = Order {
                total: bill(&basket).map_or(0, |[.., total]| total),
                id: basket.id,
                place,
                at: NOW - n as i64 * 5 * DAY - (n as i64 * 37 % 150) * MINUTE,
                address: "14 Lantern Street".to_owned(),
                lines: basket.lines,
                looks: None,
                window: None,
            };
            if n == 0 {
                order.id = LIVE.to_owned();
                order.at = NOW - 12 * MINUTE;
                order.looks = Some(24);
            }
            order
        };
        Self {
            baskets: Vec::new(),
            orders: (0..14).map(order).collect(),
            addresses: vec![
                json!({ "id": "home", "label": "Home", "line": "14 Lantern Street", "area": "old-harbor", "areaName": "Old Harbor", "hint": "Second floor. The bell says Demo." }),
                json!({ "id": "work", "label": "Work", "line": "27 Weaver Square", "area": "mill-quarter", "areaName": "Mill Quarter", "hint": "Leave it at the front desk." }),
            ],
            paid: Vec::new(),
            next: 1,
            closed: false,
        }
    }
}

pub struct Delivery;
impl Site for Delivery {
    type State = State;
    const NAME: &'static str = "delivery";
    const PORT: u16 = 8212;
    const ORIGINS: &'static [u16] = &[CATALOG, ORDERS, TRACKING];
    const FILES: &'static [Static] =
        include!("../../../test-fixtures/api-scan-sites/delivery/files.rs");
    const PAGES: &'static [Page<State>] = &[
        Page::shell("/area/{area}", "/area/old-harbor"),
        Page::shell("/place/{slug}", "/place/fornello-corner"),
        Page::shell("/checkout", "/checkout"),
        Page::shell("/login", "/login"),
        Page::shell("/orders", "/orders"),
        Page::shell("/account", "/account"),
        Page::shell("/track/{id}", "/track/R7KQ2M"),
        Page::shell("/t/{token}", "/t/xcwpcx9jtbw2ekmh"),
    ];
    const ROUTES: &'static [Route<State>] = &[
        Route::get("/config/runtime.json", runtime),
        Route::get("/v3/geo/suggest", suggest)
            .on(CATALOG)
            .needs(&["q"]),
        Route::get("/v3/kitchens", kitchens).on(CATALOG),
        Route::get("/v3/places", places)
            .on(CATALOG)
            .needs(&["area"])
            .allows(&["kitchen", "sort", "open", "cursor"]),
        Route::get("/v3/places/{slug}/menu", menu)
            .on(CATALOG)
            .encoded("application/x-msgpack", pack),
        Route::get("/v3/places/{slug}/reviews", reviews)
            .on(CATALOG)
            .allows(&["cursor"]),
        Route::get("/v3/dishes/{id}/options", options).on(CATALOG),
        Route::post("/v1/baskets", open_basket).on(ORDERS).body(&[
            ("place", "string"),
            ("dish", "string"),
            ("quantity", "integer"),
            ("choices", "[string]"),
            ("note", "?string"),
        ]),
        Route::get("/v1/baskets/{id}", read_basket).on(ORDERS),
        Route::post("/v1/baskets/{id}/lines", add_line)
            .on(ORDERS)
            .body(&[
                ("dish", "string"),
                ("quantity", "integer"),
                ("choices", "[string]"),
                ("note", "?string"),
            ]),
        Route::patch("/v1/baskets/{id}/lines/{line}", change_line)
            .on(ORDERS)
            .body(&[("quantity", "integer")]),
        Route::put("/v1/baskets/{id}/voucher", voucher)
            .on(ORDERS)
            .body(&[("code", "string")]),
        Route::get("/v1/baskets/{id}/slots", slots).on(ORDERS),
        Route::post("/v1/baskets/{id}/group", group)
            .on(ORDERS)
            .body(&[("name", "string"), ("limit", "?integer")]),
        Route::post("/v1/sessions", session)
            .on(ORDERS)
            .body(&[("email", "string"), ("password", "string")]),
        Route::get("/v1/me/orders", orders)
            .on(ORDERS)
            .for_user()
            .allows(&["cursor"]),
        Route::get("/v1/me/addresses", addresses)
            .on(ORDERS)
            .for_user(),
        Route::delete("/v1/me", close).on(ORDERS).for_user(),
        Route::post("/v1/orders", pay)
            .on(ORDERS)
            .for_user()
            .needs_header("idempotency-key")
            .body(&[
                ("basket", "string"),
                ("address", "string"),
                ("hint", "?string"),
                ("phone", "string"),
                ("slot", "string"),
                ("payment", "string"),
            ]),
        Route::post("/v1/orders/{id}/reorder", reorder)
            .on(ORDERS)
            .for_user(),
        Route::get("/v1/deliveries/{id}", delivery)
            .on(TRACKING)
            .for_user(),
        Route::post("/v1/deliveries/{id}/share", share)
            .on(TRACKING)
            .for_user(),
        Route::post("/v1/deliveries/{id}/rating", rate)
            .on(TRACKING)
            .for_user()
            .body(&[("stars", "integer"), ("note", "?string")]),
        Route::get("/v1/shared/{token}", shared).on(TRACKING),
    ];
    const KEY: &'static str =
        include_str!("../../../test-fixtures/api-scan-sites/delivery/ground-truth.json");
    const WALK: Option<&'static str> = Some(include_str!(
        "../../../test-fixtures/api-scan-sites/delivery/walk.txt"
    ));

    fn sign_in(user: &str, password: &str) -> (&'static str, String, String, String) {
        let body = json!({ "email": user, "password": password }).to_string();
        let host = format!("Host: 127.0.0.1:{ORDERS}\r\n");
        ("POST", "/v1/sessions".to_owned(), host, body)
    }
}

type Answer = Result<Value, Fail>;

fn refuse(status: u16, code: &str, message: &str) -> Fail {
    Fail {
        status,
        body: json!({ "error": code, "message": message }),
    }
}

/// A number that only depends on its seed (splitmix64).
fn mix(seed: u64) -> u64 {
    let mut z = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// An id that looks drawn and is the same on every run. It has at most 12 letters.
fn code(seed: u64, letters: u32) -> String {
    const ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    (0..letters)
        .map(|n| char::from(ALPHABET[(mix(seed) >> (5 * n)) as usize % 32]))
        .collect()
}

/// `Corn and Lime` in an address is `corn-and-lime`.
fn slug(name: &str) -> String {
    name.to_lowercase().replace(' ', "-")
}

/// A JSON value as MessagePack.
fn pack(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    pack_into(value, &mut out);
    out
}

fn pack_into(value: &Value, out: &mut Vec<u8>) {
    // The short form has the size in its first byte. The code after `wide` takes four bytes.
    let head = |out: &mut Vec<u8>, size: usize, (short, below): (u8, usize), wide: u8| {
        if size < below {
            out.push(short | size as u8);
        } else if let Ok(size) = u16::try_from(size) {
            out.push(wide);
            out.extend(size.to_be_bytes());
        } else {
            out.push(wide + 1);
            out.extend((size as u32).to_be_bytes());
        }
    };
    match value {
        Value::Null => out.push(0xc0),
        Value::Bool(yes) => out.push(0xc2 + u8::from(*yes)),
        Value::Number(number) => match (number.as_i64(), number.as_f64()) {
            (Some(small @ -32..=127), _) => out.push(small as u8),
            (Some(whole), _) => match u16::try_from(whole) {
                Ok(whole) => {
                    out.push(0xcd);
                    out.extend(whole.to_be_bytes());
                }
                Err(_) => {
                    out.push(0xd3);
                    out.extend(whole.to_be_bytes());
                }
            },
            (None, float) => {
                out.push(0xcb);
                out.extend(float.unwrap_or(0.0).to_be_bytes());
            }
        },
        Value::String(text) => {
            match u8::try_from(text.len()) {
                Ok(size @ 32..) => out.extend([0xd9, size]),
                _ => head(out, text.len(), (0xa0, 32), 0xda),
            }
            out.extend(text.as_bytes());
        }
        Value::Array(items) => {
            head(out, items.len(), (0x90, 16), 0xdc);
            items.iter().for_each(|item| pack_into(item, out));
        }
        Value::Object(fields) => {
            head(out, fields.len(), (0x80, 16), 0xde);
            for (name, value) in fields {
                pack_into(&json!(name), out);
                pack_into(value, out);
            }
        }
    }
}

fn runtime(_: &mut State, _: &mut Call<'_>) -> Answer {
    let at = |port: u16, version: &str| format!("http://127.0.0.1:{port}/{version}");
    Ok(json!({
        "release": "2026.48.2",
        "city": "Eastmere",
        "now": NOW,
        "services": {
            "catalog": at(CATALOG, "v3"),
            "orders": at(ORDERS, "v1"),
            "tracking": at(TRACKING, "v1"),
        },
        "flags": { "vouchers": true, "groupOrders": false, "courierRating": false },
        "trackEveryMs": 4_000,
        "freeDeliveryFrom": FREE_FROM,
        "promo": { "code": "SUPPER10", "text": "10% off your order tonight" },
    }))
}

/// Addresses for what a person typed: a street with or without a house number.
fn suggest(_: &mut State, call: &mut Call<'_>) -> Answer {
    let typed = call.param("q").unwrap_or("").to_lowercase();
    let is_number = |word: &&str| word.parse::<u32>().is_ok();
    let number = typed.split_whitespace().find(is_number);
    let name = typed
        .split_whitespace()
        .filter(|word| !is_number(word))
        .collect::<Vec<_>>()
        .join(" ");
    let found = STREETS
        .iter()
        .filter(|(street, _)| !name.is_empty() && street.to_lowercase().contains(&name));
    let houses = match number {
        Some(number) => vec![number],
        None if found.clone().count() < 3 => vec!["4", "18", "27"],
        None => vec!["12"],
    };
    let rows = found.flat_map(|(street, area)| {
        let (id, area) = AREAS[*area];
        houses.iter().map(move |house| {
            let line = format!("{house} {street}");
            json!({ "id": slug(&line), "line": line, "area": id, "areaName": area })
        })
    });
    Ok(json!({ "addresses": rows.take(6).collect::<Vec<_>>() }))
}

/// Whether a place brings food to a part of the town.
fn reaches(place: usize, area: usize) -> bool {
    !(place + area).is_multiple_of(4)
}

fn kitchens(_: &mut State, _: &mut Call<'_>) -> Answer {
    let rows = KITCHENS
        .iter()
        .map(|(id, name, art)| json!({ "id": id, "name": name, "art": art, "places": 4 }));
    Ok(json!({ "kitchens": rows.collect::<Vec<_>>() }))
}

fn card(index: usize) -> Value {
    let place = &PLACES[index];
    let (id, kitchen, art) = KITCHENS[index / 4];
    let other = dishes(index / 4)[1 + index % 4].art;
    json!({
        "slug": slug(place.name),
        "name": place.name,
        "kitchen": id,
        "kitchenName": kitchen,
        "art": if index.is_multiple_of(4) { art } else { other },
        "tone": index * 5 % 7,
        "rating": place.rating,
        "reviews": place.reviews,
        "minutes": [place.minutes, place.minutes + 10],
        "fee": place.fee,
        "minimum": place.minimum,
        "open": place.opens.is_empty(),
        "opens": if place.opens.is_empty() { Value::Null } else { json!(place.opens) },
    })
}

fn places(_: &mut State, call: &mut Call<'_>) -> Answer {
    let wanted = call.param("area").unwrap_or("");
    let area = AREAS
        .iter()
        .position(|(id, _)| *id == wanted)
        .ok_or_else(|| refuse(404, "unknown_area", "We do not deliver there yet."))?;
    let kitchen = call.param("kitchen");
    let open = call.param("open") == Some("true");
    let mut found: Vec<usize> = (0..PLACES.len())
        .filter(|index| reaches(*index, area))
        .filter(|index| kitchen.is_none_or(|kitchen| KITCHENS[index / 4].0 == kitchen))
        .filter(|index| !open || PLACES[*index].opens.is_empty())
        .collect();
    let recommended = |index: &usize| mix(*index as u64 * 7 + area as u64) % 100;
    found.sort_by_key(|index| {
        let place = &PLACES[*index];
        let score = match call.param("sort") {
            Some("rating") => -(place.rating * 10.0) as i64,
            Some("time") => place.minutes,
            Some("fee") => place.fee,
            _ => 0,
        };
        (!place.opens.is_empty(), score, recommended(index))
    });
    let rows: Vec<Value> = found.into_iter().map(card).collect();
    let (page, next) = cut(&rows, call, 9);
    Ok(json!({
        "area": { "id": AREAS[area].0, "name": AREAS[area].1 },
        "total": rows.len(),
        "places": page,
        "next": next,
    }))
}

fn place_at(wanted: &str) -> Result<usize, Fail> {
    PLACES
        .iter()
        .position(|place| slug(place.name) == wanted)
        .ok_or_else(|| refuse(404, "unknown_place", "This place is not with us any more."))
}

/// The id of a dish: the place and the number of the dish. Drinks start at 80.
fn dish_id(place: usize, number: usize) -> String {
    (10_000 + place * 100 + number).to_string()
}

/// The place of a dish, its list in `OPTIONS` and the dish.
fn dish(id: &str) -> Result<(usize, usize, Dish), Fail> {
    let find = || {
        let number = id.parse::<usize>().ok()?.checked_sub(10_000)?;
        let (place, number) = (number / 100, number % 100);
        PLACES.get(place)?;
        let list = if number < 80 { place / 4 } else { 9 };
        let dish = dishes(list).into_iter().nth(number % 80)?;
        let options = match dish.section {
            "Starters" | "Sides" | "Small plates" | "Warm" | "Clay oven" | "Soups" => 10,
            "Desserts" | "Sweet" | "Breakfast" => 11,
            _ => list,
        };
        Some((place, options, dish))
    };
    find().ok_or_else(|| {
        refuse(
            404,
            "unknown_dish",
            "This dish is not on the menu any more.",
        )
    })
}

/// What a dish costs at a place. No two places of a kitchen ask the same.
fn price(place: usize, dish: &Dish) -> i64 {
    (dish.price * (94 + (place % 4) as i64 * 5) / 1_000) * 10
}

/// The dishes of a place with their numbers. Each place leaves out some dishes of its
/// kitchen but never the first.
fn own(place: usize) -> Vec<(usize, Dish)> {
    let kept = |number: usize| number == 0 || !(number * 7 + place * 3).is_multiple_of(5);
    dishes(place / 4)
        .into_iter()
        .enumerate()
        .filter(|(number, _)| kept(*number))
        .collect()
}

fn menu(_: &mut State, call: &mut Call<'_>) -> Answer {
    let place = place_at(call.path("slug"))?;
    let kitchen = place / 4;
    let drinks = dishes(9)
        .into_iter()
        .enumerate()
        .map(|(n, dish)| (80 + n, dish));
    let mut sections: Vec<(&str, Vec<Value>)> = Vec::new();
    for (number, dish) in own(place).into_iter().chain(drinks) {
        let row = json!({
            "id": dish_id(place, number),
            "name": dish.name,
            "text": dish.text,
            "price": price(place, &dish),
            "art": dish.art,
            "tone": (number * 3 + place) % 7,
            "vegetarian": dish.marks.contains('v'),
            "hot": dish.marks.contains('h'),
            "popular": dish.marks.contains('p'),
        });
        match sections.last_mut() {
            Some((name, rows)) if *name == dish.section => rows.push(row),
            _ => sections.push((dish.section, vec![row])),
        }
    }
    let sections: Vec<Value> = sections
        .into_iter()
        .map(|(name, dishes)| json!({ "id": slug(name), "name": name, "dishes": dishes }))
        .collect();
    let mut head = card(place);
    head["about"] = json!(format!(
        "A small kitchen in {} that has made {} since {}.",
        AREAS[(place + 1) % 4].1,
        KITCHENS[kitchen].1.to_lowercase(),
        2_006 + place * 7 % 17
    ));
    Ok(json!({ "place": head, "sections": sections }))
}

fn reviews(_: &mut State, call: &mut Call<'_>) -> Answer {
    let place = place_at(call.path("slug"))?;
    let dishes = own(place);
    let rows: Vec<Value> = (0..WORDS.len())
        .map(|n| {
            let (text, stars) = WORDS[(place * 5 + n * 3) % WORDS.len()];
            json!({
                "id": format!("rv_{}", 7_000 + place * 40 + n),
                "name": GUESTS[(place * 3 + n * 4) % GUESTS.len()],
                "stars": stars,
                "text": text,
                "at": NOW - (n as i64 * 3 + 1) * DAY,
                "dish": dishes[n * 2 % dishes.len()].1.name,
            })
        })
        .collect();
    let (page, next) = cut(&rows, call, 6);
    // The share of each number of stars from five down to one.
    let low = ((5.0 - PLACES[place].rating) * 10.0) as i64;
    let shares = [100 - low * 4, low * 2, low, low / 2, low - low / 2];
    Ok(json!({
        "rating": PLACES[place].rating, "count": PLACES[place].reviews, "shares": shares,
        "reviews": page, "next": next,
    }))
}

/// How a call names an option: `size:32-cm`.
fn choice_id(group: &str, item: &str) -> String {
    format!("{}:{}", slug(group), slug(item))
}

fn options(_: &mut State, call: &mut Call<'_>) -> Answer {
    let (place, list, dish) = dish(call.path("id"))?;
    let groups = groups(list).into_iter().map(|group| {
        let items = group.items.iter().map(
            |(item, price)| json!({ "id": choice_id(group.name, item), "name": item, "price": price }),
        );
        json!({
            "id": slug(group.name), "name": group.name,
            "pick": if group.many { "many" } else { "one" },
            "items": items.collect::<Vec<_>>(),
        })
    });
    Ok(json!({
        "dish": call.path("id"), "price": price(place, &dish),
        "groups": groups.collect::<Vec<_>>(),
    }))
}

/// The choices a person makes without a click: the first of each group that needs one.
fn first_choices(id: &str) -> Vec<String> {
    let groups = dish(id).map_or_else(|_| Vec::new(), |(_, list, _)| groups(list));
    let needed = groups.iter().filter(|group| !group.many);
    needed
        .map(|group| choice_id(group.name, group.items[0].0))
        .collect()
}

/// The names and the price of the choices of a line.
fn chosen(list: usize, choices: &[String]) -> Result<(Vec<&'static str>, i64), Fail> {
    let (mut names, mut price) = (Vec::new(), 0);
    for group in groups(list) {
        let picked = group
            .items
            .iter()
            .filter(|(item, _)| choices.contains(&choice_id(group.name, item)))
            .collect::<Vec<_>>();
        if !group.many && picked.len() != 1 {
            let message = format!("Choose one of {}.", group.name);
            return Err(refuse(422, "choice_missing", &message));
        }
        names.extend(picked.iter().map(|(item, _)| *item));
        price += picked.iter().map(|(_, price)| price).sum::<i64>();
    }
    if names.len() != choices.len() {
        return Err(refuse(422, "unknown_choice", "This option is sold out."));
    }
    Ok((names, price))
}

/// What a line costs.
fn cost(line: &Line) -> Result<i64, Fail> {
    let (place, list, dish) = dish(&line.dish)?;
    Ok((price(place, &dish) + chosen(list, &line.choices)?.1) * line.quantity)
}

/// Code and text of the vouchers.
const VOUCHERS: [(&str, &str); 2] = [
    ("SUPPER10", "10% off the food"),
    ("FREERIDE", "Free delivery"),
];

/// Food, delivery, service, discount and total of a basket.
fn bill(basket: &Basket) -> Result<[i64; 5], Fail> {
    let place = &PLACES[basket.place];
    let food = basket.lines.iter().map(cost).sum::<Result<i64, Fail>>()?;
    let ride = if food == 0 || food >= FREE_FROM {
        0
    } else {
        place.fee
    };
    let service = if food == 0 {
        0
    } else {
        (food / 20).clamp(99, 299)
    };
    let discount = match basket.voucher {
        Some(0) => food / 10,
        Some(_) => ride,
        None => 0,
    };
    Ok([
        food,
        ride,
        service,
        discount,
        food + ride + service - discount,
    ])
}

/// A basket as every call of it answers. The server does the sums and never the page.
fn show(basket: &Basket) -> Answer {
    let place = &PLACES[basket.place];
    let [food, ride, service, discount, total] = bill(basket)?;
    let mut lines = Vec::new();
    for line in &basket.lines {
        let (_, list, dish) = dish(&line.dish)?;
        lines.push(json!({
            "id": line.id, "dish": line.dish, "name": dish.name, "quantity": line.quantity,
            "choices": chosen(list, &line.choices)?.0, "note": line.note, "total": cost(line)?,
        }));
    }
    let voucher = basket
        .voucher
        .map(|n| json!({ "code": VOUCHERS[n].0, "text": VOUCHERS[n].1 }));
    Ok(json!({
        "id": basket.id,
        "place": { "slug": slug(place.name), "name": place.name, "minutes": [place.minutes, place.minutes + 10] },
        "lines": lines,
        "count": basket.lines.iter().map(|line| line.quantity).sum::<i64>(),
        "voucher": voucher,
        "food": food, "delivery": ride, "service": service, "discount": discount, "total": total,
        "missing": (place.minimum - food).max(0),
    }))
}

fn basket<'a>(state: &'a mut State, id: &str) -> Result<&'a mut Basket, Fail> {
    state
        .baskets
        .iter_mut()
        .find(|basket| basket.id == id)
        .ok_or_else(|| {
            refuse(
                404,
                "unknown_basket",
                "This basket is gone. Start a new one.",
            )
        })
}

/// The line a call describes. It fits the place and its choices are complete.
fn line(call: &Call<'_>, place: usize, id: u32) -> Result<Line, Fail> {
    let choices = call.fields["choices"].as_array().into_iter().flatten();
    let line = Line {
        id,
        dish: call.text("dish").to_owned(),
        quantity: call.number("quantity"),
        choices: choices
            .filter_map(|choice| choice.as_str().map(str::to_owned))
            .collect(),
        note: call.text("note").chars().take(200).collect(),
    };
    if dish(&line.dish)?.0 != place {
        return Err(refuse(
            422,
            "other_place",
            "This dish is from another place.",
        ));
    }
    if !(1..=20).contains(&line.quantity) {
        return Err(refuse(422, "bad_quantity", "Order between 1 and 20."));
    }
    cost(&line)?;
    Ok(line)
}

fn new_basket(state: &mut State, place: usize, lines: Vec<Line>) -> Answer {
    let basket = Basket {
        id: format!("bk_{}", code(u64::from(state.next), 10)),
        place,
        lines,
        voucher: None,
    };
    state.next += 1;
    let answer = show(&basket);
    state.baskets.push(basket);
    answer
}

fn open_basket(state: &mut State, call: &mut Call<'_>) -> Answer {
    let place = place_at(call.text("place"))?;
    if !PLACES[place].opens.is_empty() {
        return Err(refuse(409, "closed", "This place is closed right now."));
    }
    let line = line(call, place, 1)?;
    new_basket(state, place, vec![line])
}

fn read_basket(state: &mut State, call: &mut Call<'_>) -> Answer {
    show(basket(state, call.path("id"))?)
}

fn add_line(state: &mut State, call: &mut Call<'_>) -> Answer {
    let basket = basket(state, call.path("id"))?;
    let next = basket.lines.last().map_or(1, |line| line.id + 1);
    let line = line(call, basket.place, next)?;
    // The same dish with the same choices is one line.
    let twin = basket.lines.iter_mut().find(|old| {
        (&old.dish, &old.choices, &old.note) == (&line.dish, &line.choices, &line.note)
    });
    match twin {
        Some(old) => old.quantity = (old.quantity + line.quantity).min(20),
        None => basket.lines.push(line),
    }
    show(basket)
}

/// A quantity of zero takes the line out.
fn change_line(state: &mut State, call: &mut Call<'_>) -> Answer {
    let basket = basket(state, call.path("id"))?;
    let wanted = call.path("line");
    let line = basket
        .lines
        .iter_mut()
        .find(|line| line.id.to_string() == wanted)
        .ok_or_else(|| {
            refuse(
                404,
                "unknown_line",
                "This dish is no longer in your basket.",
            )
        })?;
    line.quantity = call.number("quantity").clamp(0, 20);
    basket.lines.retain(|line| line.quantity > 0);
    show(basket)
}

fn voucher(state: &mut State, call: &mut Call<'_>) -> Answer {
    let basket = basket(state, call.path("id"))?;
    let typed = call.text("code").trim().to_uppercase();
    let known = VOUCHERS.iter().position(|(code, _)| *code == typed);
    basket.voucher =
        Some(known.ok_or_else(|| refuse(422, "unknown_voucher", "We do not know this code."))?);
    show(basket)
}

/// Id, start and end of the times a place can bring the food.
fn times(place: usize) -> Vec<(String, i64, i64)> {
    let minutes = PLACES[place].minutes;
    let soon = (
        "now".to_owned(),
        NOW + minutes * MINUTE,
        NOW + (minutes + 10) * MINUTE,
    );
    let first = NOW - NOW % (15 * MINUTE) + 60 * MINUTE;
    let later = (0..11).map(|n| {
        let from = first + n * 15 * MINUTE;
        let clock = from % DAY / MINUTE;
        (
            format!("{:02}{:02}", clock / 60, clock % 60),
            from,
            from + 15 * MINUTE,
        )
    });
    std::iter::once(soon).chain(later).collect()
}

fn slots(state: &mut State, call: &mut Call<'_>) -> Answer {
    let place = basket(state, call.path("id"))?.place;
    let rows = times(place)
        .into_iter()
        .map(|(id, from, to)| json!({ "id": id, "from": from, "to": to }));
    Ok(json!({ "slots": rows.collect::<Vec<_>>() }))
}

fn group(state: &mut State, call: &mut Call<'_>) -> Answer {
    let basket = basket(state, call.path("id"))?;
    let invite = code(basket.id.bytes().map(u64::from).sum(), 5);
    Ok(json!({
        "basket": basket.id, "name": call.text("name"), "invite": invite,
        "limit": call.fields["limit"].as_i64(), "closesAt": NOW + 45 * MINUTE,
    }))
}

fn session(state: &mut State, call: &mut Call<'_>) -> Answer {
    if state.closed || (call.text("email"), call.text("password")) != (DEMO.0, DEMO.1) {
        return Err(refuse(
            401,
            "bad_credentials",
            "Email or password is wrong.",
        ));
    }
    Ok(json!({
        "token": auth::issue(DEMO.0, "user", SESSION_SECONDS),
        "customer": {
            "name": DEMO.2, "email": DEMO.0, "phone": "+1 555 0142",
            "payments": [
                { "id": "card", "name": "Card ending in 4411" },
                { "id": "cash", "name": "Cash at the door" },
            ],
        },
    }))
}

/// A token outlives the account it was made for.
fn account_open(state: &State) -> Result<(), Fail> {
    match state.closed {
        true => Err(refuse(401, "account_closed", "This account was deleted.")),
        false => Ok(()),
    }
}

fn status(order: &Order) -> &'static str {
    match order.looks {
        None => "delivered",
        Some(0..3) => "confirmed",
        Some(3..8) => "cooking",
        Some(_) => "on_the_way",
    }
}

fn orders(state: &mut State, call: &mut Call<'_>) -> Answer {
    account_open(state)?;
    let rows: Vec<Value> = state
        .orders
        .iter()
        .map(|order| {
            let card = card(order.place);
            let lines = order.lines.iter().filter_map(|line| {
                let name = dish(&line.dish).ok()?.2.name;
                Some(json!({ "name": name, "quantity": line.quantity }))
            });
            json!({
                "id": order.id, "at": order.at, "status": status(order), "total": order.total,
                "address": order.address, "lines": lines.collect::<Vec<_>>(),
                "place": { "slug": card["slug"], "name": card["name"], "art": card["art"], "tone": card["tone"] },
            })
        })
        .collect();
    let (rows, next) = cut(&rows, call, 5);
    Ok(json!({ "orders": rows, "next": next }))
}

fn addresses(state: &mut State, _: &mut Call<'_>) -> Answer {
    account_open(state)?;
    Ok(json!({ "addresses": state.addresses }))
}

fn close(state: &mut State, _: &mut Call<'_>) -> Answer {
    account_open(state)?;
    state.closed = true;
    Ok(Value::Null)
}

fn pay(state: &mut State, call: &mut Call<'_>) -> Answer {
    account_open(state)?;
    let receipt = |order: &Order| {
        Ok(json!({ "id": order.id, "status": status(order), "total": order.total }))
    };
    // The same key is the same payment.
    let key = call.request.header("idempotency-key").unwrap_or("");
    let earlier = state.paid.iter().find(|(paid, _)| paid == key);
    if let Some((_, id)) = earlier {
        return receipt(find_order(&state.orders, id)?);
    }
    let basket = basket(state, call.text("basket"))?;
    let [food, .., total] = bill(basket)?;
    let id = basket.id.clone();
    let place = basket.place;
    if food < PLACES[place].minimum {
        return Err(refuse(
            422,
            "too_small",
            "This is less than the smallest order.",
        ));
    }
    let wanted = call.text("slot");
    let (_, from, to) = times(place)
        .into_iter()
        .find(|(slot, ..)| slot == wanted)
        .ok_or_else(|| {
            refuse(
                422,
                "unknown_slot",
                "This time is taken. Choose another one.",
            )
        })?;
    if !matches!(call.text("payment"), "card" | "cash") {
        return Err(refuse(422, "unknown_payment", "Choose how to pay."));
    }
    let address = call.text("address").trim().to_owned();
    if street(&address).is_none() {
        return Err(refuse(
            422,
            "unknown_address",
            "We do not know this street. Check how it is written.",
        ));
    }
    if !address.contains(|letter: char| letter.is_ascii_digit()) {
        return Err(refuse(422, "no_house_number", "Add the house number."));
    }
    let digits = |text: &str| text.chars().filter(char::is_ascii_digit).count();
    if digits(call.text("phone")) < 7 {
        return Err(refuse(422, "bad_phone", "Check the phone number."));
    }
    let lines = std::mem::take(&mut basket.lines);
    let order = Order {
        id: code(500 + u64::from(state.next), 6),
        place,
        at: NOW,
        address,
        lines,
        total,
        looks: Some(0),
        window: (wanted != "now").then_some([from, to]),
    };
    state.next += 1;
    state.baskets.retain(|basket| basket.id != id);
    state.paid.push((key.to_owned(), order.id.clone()));
    let answer = receipt(&order);
    state.orders.insert(0, order);
    answer
}

/// The street of an address the way the town writes it.
fn street(address: &str) -> Option<&'static str> {
    let written = address.to_lowercase();
    let mut streets = STREETS.iter().map(|(street, _)| *street);
    streets.find(|street| written.contains(&street.to_lowercase()))
}

fn find_order<'a>(orders: &'a [Order], id: &str) -> Result<&'a Order, Fail> {
    orders
        .iter()
        .find(|order| order.id == id)
        .ok_or_else(|| refuse(404, "unknown_order", "We cannot find this order."))
}

fn reorder(state: &mut State, call: &mut Call<'_>) -> Answer {
    account_open(state)?;
    let order = find_order(&state.orders, call.path("id"))?;
    let copy = |line: &Line| Line {
        id: line.id,
        dish: line.dish.clone(),
        quantity: line.quantity,
        choices: line.choices.clone(),
        note: line.note.clone(),
    };
    let (place, lines) = (order.place, order.lines.iter().map(copy).collect());
    new_basket(state, place, lines)
}

/// The corners of the town map that a trip can use. The map is 1,000 wide and 640 high.
const ACROSS: [f64; 8] = [70.0, 190.0, 320.0, 450.0, 590.0, 720.0, 840.0, 940.0];
const DOWN: [f64; 5] = [80.0, 190.0, 300.0, 410.0, 520.0];

/// The town lies in the middle of an ocean.
fn point(x: f64, y: f64) -> Value {
    let round = |value: f64| (value * 1e6).round() / 1e6;
    json!({ "lat": round(38.76 - y * 0.000_05), "lng": round(-40.22 + x * 0.000_06) })
}

/// Where a trip leads: from the place along the streets to the door. The map names five
/// streets and a door in one of them lies on it.
fn way(order: &Order) -> [(f64, f64); 4] {
    let number = order.address.bytes().map(usize::from).sum::<usize>();
    let start = (ACROSS[order.place % 2], DOWN[order.place % 3]);
    let (column, row) = match street(&order.address) {
        Some("Kiln Street") => (6 + number % 2, 0),
        // It ends at the park.
        Some("Weaver Square") => (5, 1),
        Some("Old Mill Road") => (6 + number % 2, 2),
        Some("Lantern Street") => (5 + number % 3, 3),
        Some("Harbor Walk") => (5 + number % 3, 4),
        _ => (5 + number % 3, 3 + number % 2),
    };
    let door = (ACROSS[column], DOWN[row]);
    let turn = ACROSS[3 + order.place % 2];
    [start, (turn, start.1), (turn, door.1), door]
}

/// The spot on a way after `part` of its length.
fn along(way: &[(f64, f64)], part: f64) -> (f64, f64) {
    let leg = |ends: &[(f64, f64)]| (ends[1].0 - ends[0].0).abs() + (ends[1].1 - ends[0].1).abs();
    let mut left = way.windows(2).map(leg).sum::<f64>() * part;
    for ends in way.windows(2) {
        let size = leg(ends);
        if left <= size {
            let part = if size > 0.0 { left / size } else { 0.0 };
            let between = |from: f64, to: f64| from + (to - from) * part;
            return (between(ends[0].0, ends[1].0), between(ends[0].1, ends[1].1));
        }
        left -= size;
    }
    way[way.len() - 1]
}

/// A trip as its page shows it. The courier moves when somebody looks and not with the
/// clock so that every run sees the same trip. The last steps never come: the order of the
/// demo account is on its way however long a run takes. An order for later waits.
fn trip(order: &mut Order) -> Value {
    if order.window.is_none() {
        order.looks = order.looks.map(|looks| looks + 1);
    }
    let part = match order.looks {
        None => 1.0,
        Some(looks) => (f64::from(looks.saturating_sub(8)) / 100.0).min(0.96),
    };
    let way = way(order);
    let at = along(&way, part);
    let courier = ["Ilse", "Tomas", "Noor"][order.place % 3];
    json!({
        "id": order.id,
        "status": status(order),
        "minutesLeft": ((1.0 - part) * PLACES[order.place].minutes as f64).ceil() as i64,
        "window": order.window,
        "placedAt": order.at,
        "place": { "name": PLACES[order.place].name, "at": point(way[0].0, way[0].1) },
        "door": { "line": order.address, "at": point(way[3].0, way[3].1) },
        "route": way.map(|(x, y)| point(x, y)),
        "bounds": { "from": point(0.0, 0.0), "to": point(1_000.0, 640.0) },
        "courier": { "name": courier, "vehicle": "Cargo bike", "at": point(at.0, at.1) },
    })
}

/// The word in a link that opens a trip without a sign in.
fn token(order: &Order) -> String {
    let seed = order
        .id
        .bytes()
        .fold(7, |seed, byte| mix(seed ^ u64::from(byte)));
    format!("{}{}", code(seed, 8), code(seed + 1, 8)).to_lowercase()
}

fn find_trip<'a>(state: &'a mut State, wanted: &str) -> Result<&'a mut Order, Fail> {
    state
        .orders
        .iter_mut()
        .find(|order| order.id == wanted || token(order) == wanted)
        .ok_or_else(|| refuse(404, "unknown_delivery", "We cannot find this delivery."))
}

fn delivery(state: &mut State, call: &mut Call<'_>) -> Answer {
    account_open(state)?;
    Ok(trip(find_trip(state, call.path("id"))?))
}

fn share(state: &mut State, call: &mut Call<'_>) -> Answer {
    account_open(state)?;
    let token = token(find_trip(state, call.path("id"))?);
    Ok(json!({ "token": token, "path": format!("/t/{token}"), "until": NOW + 120 * MINUTE }))
}

fn rate(state: &mut State, call: &mut Call<'_>) -> Answer {
    account_open(state)?;
    let order = find_trip(state, call.path("id"))?;
    if order.looks.is_some() {
        return Err(refuse(
            409,
            "not_delivered",
            "This order is still on its way.",
        ));
    }
    if !(1..=5).contains(&call.number("stars")) {
        return Err(refuse(422, "bad_stars", "Give one to five stars."));
    }
    Ok(json!({ "id": order.id, "stars": call.number("stars"), "note": call.text("note") }))
}

/// The trip of a shared link. It says nothing about the house number.
fn shared(state: &mut State, call: &mut Call<'_>) -> Answer {
    let wanted = call.path("token");
    let order = find_trip(state, wanted)?;
    if order.id == wanted {
        return Err(refuse(
            404,
            "unknown_delivery",
            "We cannot find this delivery.",
        ));
    }
    let street = street(&order.address).unwrap_or_default();
    let mut trip = trip(order);
    trip["door"]["line"] = json!(street);
    Ok(trip)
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

    fn send(
        state: &Mutex<State>,
        port: u16,
        (method, target): (&str, &str),
        signed: bool,
        fields: Value,
    ) -> Response {
        let token = signed.then(|| auth::issue(DEMO.0, "user", 60));
        let headers = format!("Host: 127.0.0.1:{port}\r\nIdempotency-Key: k1\r\n");
        testkit::call::<Delivery>(
            state,
            method,
            target,
            token.as_deref(),
            &headers,
            &fields.to_string(),
        )
    }

    fn pizza(quantity: i64) -> Value {
        json!({ "place": "fornello-corner", "dish": "10000", "quantity": quantity, "choices": ["size:32-cm"] })
    }

    #[test]
    fn the_key_agrees_with_the_copy() {
        truth::check::<Delivery>(Delivery::KEY).unwrap_or_else(|problems| panic!("{problems:#?}"));
    }

    #[test]
    fn a_menu_is_message_pack_and_a_place_nobody_knows_is_json() {
        let value = json!({ "a": [1, -1, 300, -300, 0.5], "b": null, "c": true, "d": "x" });
        let mut wanted = vec![0x84, 0xa1, b'a', 0x95, 1, 0xff, 0xcd, 1, 44, 0xd3];
        wanted.extend((-300i64).to_be_bytes());
        wanted.push(0xcb);
        wanted.extend(0.5f64.to_be_bytes());
        wanted.extend([0xa1, b'b', 0xc0, 0xa1, b'c', 0xc3, 0xa1, b'd', 0xa1, b'x']);
        assert_eq!(pack(&value), wanted);
        assert_eq!(pack(&json!("x".repeat(40)))[..2], [0xd9, 40]);
        assert_eq!(pack(&json!(vec![0; 20]))[..3], [0xdc, 0, 20]);

        let state = Mutex::new(State::default());
        let get = |slug: &str| {
            let target = format!("/v3/places/{slug}/menu");
            send(&state, CATALOG, ("GET", &target), false, Value::Null)
        };
        let menu = get("fornello-corner");
        assert_eq!(
            (menu.status, menu.content_type.as_str(), menu.body[0]),
            (200, "application/x-msgpack", 0x82)
        );
        let none = get("nowhere");
        assert_eq!(
            (none.status, body(&none)["error"].as_str()),
            (404, Some("unknown_place"))
        );
    }

    #[test]
    fn every_line_of_the_menus_and_the_options_is_read() {
        let filled = |text: &str| text.lines().filter(|line| !line.trim().is_empty()).count();
        for (list, text) in MENUS.iter().enumerate() {
            assert_eq!(dishes(list).len(), filled(text), "{text}");
        }
        for (list, text) in OPTIONS.iter().enumerate() {
            assert_eq!(groups(list).len(), filled(text), "{text}");
            let items = groups(list)
                .iter()
                .map(|group| group.items.len())
                .sum::<usize>();
            let commas = text.matches(',').count();
            assert_eq!(items, commas + groups(list).len(), "{text}");
        }
    }

    #[test]
    fn the_server_does_the_sums_of_a_basket_after_each_change() {
        let state = Mutex::new(State::default());
        let opened = body(&send(
            &state,
            ORDERS,
            ("POST", "/v1/baskets"),
            false,
            pizza(1),
        ));
        // 10.20 for the pizza and 3.50 for its size.
        assert_eq!(
            (&opened["food"], &opened["delivery"]),
            (&json!(1_370), &json!(190))
        );
        let at = format!("/v1/baskets/{}", opened["id"].as_str().expect("an id"));
        let line = format!("{at}/lines/1");
        let three = send(
            &state,
            ORDERS,
            ("PATCH", &line),
            false,
            json!({ "quantity": 3 }),
        );
        let three = body(&three);
        assert_eq!(
            (&three["food"], &three["delivery"]),
            (&json!(4_110), &json!(0))
        );
        let code = format!("{at}/voucher");
        let bad = send(
            &state,
            ORDERS,
            ("PUT", &code),
            false,
            json!({ "code": "NOPE" }),
        );
        assert_eq!(bad.status, 422);
        send(
            &state,
            ORDERS,
            ("PUT", &code),
            false,
            json!({ "code": "supper10" }),
        );
        let read = body(&send(&state, ORDERS, ("GET", &at), false, Value::Null));
        assert_eq!(
            (&read["discount"], &read["total"]),
            (&json!(411), &json!(3_904))
        );
        let gone = send(
            &state,
            ORDERS,
            ("PATCH", &line),
            false,
            json!({ "quantity": 0 }),
        );
        assert_eq!(body(&gone)["total"], 0);
    }

    #[test]
    fn a_basket_refuses_a_dish_without_its_choices_and_one_of_another_place() {
        let state = Mutex::new(State::default());
        let open = |fields: Value| {
            let answer = send(&state, ORDERS, ("POST", "/v1/baskets"), false, fields);
            (
                answer.status,
                body(&answer)["error"].as_str().unwrap_or("").to_owned(),
            )
        };
        let with = |name: &str, value: Value| {
            let mut fields = pizza(1);
            fields[name] = value;
            open(fields)
        };
        assert_eq!(
            with("choices", json!([])),
            (422, "choice_missing".to_owned())
        );
        let extra = json!(["size:32-cm", "extras:gold"]);
        assert_eq!(with("choices", extra), (422, "unknown_choice".to_owned()));
        assert_eq!(
            with("dish", json!("10100")),
            (422, "other_place".to_owned())
        );
        assert_eq!(
            with("place", json!("blistered-crust")),
            (409, "closed".to_owned())
        );
    }

    #[test]
    fn the_same_payment_key_makes_one_order() {
        let state = Mutex::new(State::default());
        let opened = body(&send(
            &state,
            ORDERS,
            ("POST", "/v1/baskets"),
            false,
            pizza(2),
        ));
        let fields = json!({ "basket": opened["id"], "address": "14 Lantern Street", "phone": "+1 555 0142", "slot": "now", "payment": "card" });
        let pay = |signed| {
            send(
                &state,
                ORDERS,
                ("POST", "/v1/orders"),
                signed,
                fields.clone(),
            )
        };
        assert_eq!(pay(false).status, 401);
        let (first, again) = (pay(true), pay(true));
        assert_eq!((first.status, again.status), (201, 201));
        assert_eq!(body(&first)["id"], body(&again)["id"]);
        let list = send(&state, ORDERS, ("GET", "/v1/me/orders"), true, Value::Null);
        assert_eq!(body(&list)["orders"][0]["id"], body(&first)["id"]);
        assert_eq!(body(&list)["orders"][1]["id"], LIVE);
    }

    #[test]
    fn a_past_order_could_have_been_made() {
        for order in State::default().orders {
            let menu = own(order.place);
            let food: i64 = order.lines.iter().map(|line| cost(line).unwrap_or(0)).sum();
            assert!(food >= PLACES[order.place].minimum, "{}: {food}", order.id);
            for line in &order.lines {
                let on_menu =
                    |(number, _): &(usize, Dish)| dish_id(order.place, *number) == line.dish;
                assert!(menu.iter().any(on_menu), "{}: {}", order.id, line.dish);
            }
        }
    }

    #[test]
    fn an_order_for_later_waits_and_a_wrong_phone_is_refused() {
        let state = Mutex::new(State::default());
        let opened = send(&state, ORDERS, ("POST", "/v1/baskets"), false, pizza(1));
        let basket = body(&opened)["id"].clone();
        let pay = |address: &str, phone: &str| {
            let fields = json!({ "basket": basket, "address": address, "phone": phone, "slot": "1945", "payment": "cash" });
            body(&send(&state, ORDERS, ("POST", "/v1/orders"), true, fields))
        };
        assert_eq!(pay("8 Kiln Street", "abc")["error"], "bad_phone");
        assert_eq!(
            pay("Kiln Street", "+1 555 0142")["error"],
            "no_house_number"
        );
        let paid = pay("8 Kiln Street", "+1 555 0142");
        let target = format!("/v1/deliveries/{}", paid["id"].as_str().expect("an id"));
        let look = || body(&send(&state, TRACKING, ("GET", &target), true, Value::Null));
        for _ in 0..4 {
            look();
        }
        let trip = look();
        assert_eq!(trip["status"], "confirmed");
        assert_eq!(trip["window"][0], NOW + 85 * MINUTE);
        // The map writes Kiln Street on the first street from the top.
        assert_eq!(trip["door"]["at"]["lat"], point(0.0, DOWN[0])["lat"]);
    }

    #[test]
    fn a_shared_link_opens_one_trip_without_a_sign_in_and_hides_the_house() {
        let state = Mutex::new(State::default());
        let trip = format!("/v1/deliveries/{LIVE}");
        let ask =
            |target: &str, signed| send(&state, TRACKING, ("GET", target), signed, Value::Null);
        assert_eq!(ask(&trip, false).status, 401);
        let first = body(&ask(&trip, true));
        let shared = send(
            &state,
            TRACKING,
            ("POST", &format!("{trip}/share")),
            true,
            Value::Null,
        );
        let token = body(&shared)["token"].as_str().expect("a token").to_owned();
        let seen = body(&ask(&format!("/v1/shared/{token}"), false));
        assert_eq!(seen["door"]["line"], "Lantern Street");
        // Each look moves the courier.
        assert_ne!(seen["courier"]["at"], first["courier"]["at"]);
        assert_eq!(ask(&format!("/v1/shared/{LIVE}"), false).status, 404);
    }

    #[test]
    fn a_deleted_account_stays_out() {
        let state = Mutex::new(State::default());
        let enter = json!({ "email": DEMO.0, "password": DEMO.1 });
        let sign_in = || {
            send(
                &state,
                ORDERS,
                ("POST", "/v1/sessions"),
                false,
                enter.clone(),
            )
        };
        assert_eq!(sign_in().status, 201);
        assert_eq!(
            send(&state, ORDERS, ("DELETE", "/v1/me"), true, Value::Null).status,
            204
        );
        assert_eq!(sign_in().status, 401);
        let list = send(&state, ORDERS, ("GET", "/v1/me/orders"), true, Value::Null);
        assert_eq!(list.status, 401);
    }
}
