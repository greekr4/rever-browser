export const count = (value) => value.toLocaleString('en-US');
export const many = (value, word) => `${count(value)} ${word}${value === 1 ? '' : 's'}`;
export const dollars = (value) => `$${count(value)}`;
export const price = (course) => (course.opens ? `Opens ${course.opens}` : course.price ? dollars(course.price) : 'Free');
export const length = (minutes) => (minutes < 60 ? `${minutes} min` : `${Math.floor(minutes / 60)} h ${minutes % 60} min`);
export const initials = (name) => name.split(' ').map((word) => word[0]).join('');
export const firstName = (name) => name.split(' ')[0];
