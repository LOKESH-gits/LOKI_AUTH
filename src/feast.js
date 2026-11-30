'use strict';

const { HttpError } = require('./validation');

const fail = (message, fields = {}) => {
  throw new HttpError(422, 'VALIDATION', message, fields);
};

const obj = v => v && typeof v === 'object' && !Array.isArray(v);
const text = (v, max, field, required = false) => {
  if (typeof v !== 'string') fail(`${field} must be text.`, { [field]: 'Invalid text.' });
  const s = v.trim();
  if (s.length > max || (required && !s)) {
    fail(`${field} is invalid.`, { [field]: `Use ${required ? '1' : '0'}–${max} characters.` });
  }
  return s;
};
const number = (v, min, max, field) => {
  if (!Number.isFinite(v) || v < min || v > max) {
    fail(`${field} is invalid.`, { [field]: `Use a number from ${min} to ${max}.` });
  }
  return v;
};
const photo = (v, field) => {
  if (v === undefined || v === null || v === '') return '';
  if (typeof v !== 'string' || v.length > 2048) fail(`${field} is invalid.`);
  let u;
  try { u = new URL(v); } catch { fail(`${field} must be a secure image URL.`); }
  if (u.protocol !== 'https:' || u.username || u.password) {
    fail(`${field} must be a secure HTTPS URL.`);
  }
  return u.href;
};
const id = v => {
  if (typeof v !== 'string' || !/^[a-z0-9][a-z0-9-]{0,79}$/.test(v)) {
    fail('Invalid content ID.', { id: 'Use lowercase letters, numbers and hyphens.' });
  }
  return v;
};
const status = v => {
  if (v === undefined) return 'draft';
  if (!['draft', 'published'].includes(v)) fail('Status must be draft or published.');
  return v;
};

function recipe(input, expectedId) {
  if (!obj(input)) fail('Recipe must be an object.');
  const rid = id(input.id);
  if (expectedId && rid !== expectedId) fail('Recipe ID cannot be changed.');
  if (!Array.isArray(input.cats) || input.cats.length < 1 || input.cats.length > 12) fail('Recipe categories are invalid.');
  if (!Array.isArray(input.ings) || input.ings.length < 1 || input.ings.length > 100) fail('Recipe ingredients are invalid.');
  if (!Array.isArray(input.steps) || input.steps.length < 1 || input.steps.length > 100) fail('Recipe steps are invalid.');
  if (!obj(input.art) || !Array.isArray(input.art.cols) || input.art.cols.length < 1 || input.art.cols.length > 8) fail('Recipe artwork is invalid.');

  const ings = input.ings.map((x, i) => {
    if (!obj(x)) fail('Invalid ingredient.');
    return {
      name: text(x.name, 100, `ings.${i}.name`, true),
      qty: number(x.qty, 0, 1000000, `ings.${i}.qty`),
      unit: text(x.unit, 20, `ings.${i}.unit`, true)
    };
  });
  const steps = input.steps.map((x, i) => {
    if (!obj(x)) fail('Invalid cooking step.');
    const out = { t: text(x.t, 1500, `steps.${i}.t`, true) };
    if (x.sec !== undefined) out.sec = number(x.sec, 0, 86400, `steps.${i}.sec`);
    return out;
  });
  const cats = input.cats.map((x, i) => text(x, 40, `cats.${i}`, true));
  const cols = input.art.cols.map((x, i) => {
    const c = text(x, 20, `art.cols.${i}`, true);
    if (!/^#[0-9a-fA-F]{6}$/.test(c)) fail('Invalid artwork colour.');
    return c;
  });

  let story = null;
  if (input.story !== null && input.story !== undefined) {
    if (!obj(input.story)) fail('Story must be an object or null.');
    story = {
      sample: input.story.sample === true,
      by: text(input.story.by || '', 40, 'story.by'),
      year: input.story.year === '' ? '' : number(input.story.year, 1900, 2100, 'story.year'),
      occasion: text(input.story.occasion || '', 50, 'story.occasion'),
      memory: text(input.story.memory || '', 700, 'story.memory'),
      tip: text(input.story.tip || '', 200, 'story.tip'),
      photo: photo(input.story.photo, 'story.photo')
    };
  }

  return {
    id: rid,
    title: text(input.title, 100, 'title', true),
    desc: text(input.desc, 600, 'desc'),
    cats,
    cuisine: text(input.cuisine, 60, 'cuisine', true),
    prep: number(input.prep, 0, 1440, 'prep'),
    cook: number(input.cook, 0, 1440, 'cook'),
    servings: number(input.servings, 1, 100, 'servings'),
    diff: text(input.diff, 30, 'diff', true),
    art: { kind: text(input.art.kind, 30, 'art.kind', true), cols },
    ings,
    steps,
    pop: number(input.pop, 0, 100000000, 'pop'),
    by: text(input.by || '', 60, 'by'),
    created: number(input.created, 0, Number.MAX_SAFE_INTEGER, 'created'),
    note: text(input.note || '', 1000, 'note'),
    photo: photo(input.photo, 'photo'),
    story
  };
}

function collection(input, expectedId) {
  if (!obj(input)) fail('Collection must be an object.');
  const cid = id(input.id);
  if (expectedId && cid !== expectedId) fail('Collection ID cannot be changed.');
  if (!Array.isArray(input.ids) || input.ids.length > 200) fail('Collection recipe IDs are invalid.');
  const ids = [...new Set(input.ids.map(id))];
  return {
    id: cid,
    name: text(input.name, 40, 'name', true),
    desc: text(input.desc || '', 100, 'desc'),
    ids
  };
}

function profile(input) {
  if (!obj(input)) fail('Profile must be an object.');
  return {
    name: text(input.name, 40, 'name', true),
    role: text(input.role, 100, 'role'),
    intro: text(input.intro, 600, 'intro'),
    philosophy: text(input.philosophy, 400, 'philosophy'),
    why: text(input.why, 600, 'why'),
    photo: photo(input.photo, 'photo')
  };
}

module.exports = { recipe, collection, profile, status, id };
