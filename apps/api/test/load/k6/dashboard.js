// k6 scenario for the Vulnfleet dashboard API. Run by fleet.load.ts, which seeds the
// database and passes the targets through environment variables.
//
// Each virtual user is a person using the portal: it opens a page (the API calls that
// page makes, in parallel, as the browser does), reads it for 1 to 3 seconds, and opens
// another. Half the users are platform admins, half see only part of the fleet.
/* global __ENV */
import http from 'k6/http';
import { check, sleep } from 'k6';

const BASE = __ENV.BASE_URL;
const USERS = [
  { name: 'admin', cookie: __ENV.ADMIN_COOKIE },
  { name: 'viewer', cookie: __ENV.VIEWER_COOKIE },
];
const CLUSTERS = (__ENV.CLUSTER_IDS || '').split(',');
const VIEWER_CLUSTERS = CLUSTERS.slice(0, 5);
const CVES = (__ENV.CVE_IDS || '').split(',');
const IMAGES = (__ENV.IMAGE_IDS || '').split(',');
const VUS = Number(__ENV.VUS || 30);
const DURATION = __ENV.DURATION || '60s';
const P95 = Number(__ENV.P95_MS || 500);

const ENDPOINTS = [
  'overview',
  'trends',
  'findings',
  'findings_filtered',
  'findings_search',
  'findings_image',
  'vulnerabilities',
  'vulnerabilities_filtered',
  'vulnerability',
  'images',
  'filter_options',
  'cluster',
];

export const options = {
  scenarios: {
    people: { executor: 'constant-vus', vus: VUS, duration: DURATION },
    // One person exporting a cluster's critical findings to CSV every few seconds.
    export: { executor: 'constant-vus', vus: 1, duration: DURATION, exec: 'exportCsv' },
  },
  thresholds: Object.fromEntries([
    ['http_req_failed', ['rate<0.001']],
    ['checks', ['rate>0.999']],
    ...ENDPOINTS.map((name) => [`http_req_duration{endpoint:${name}}`, [`p(95)<${P95}`]]),
    ['http_req_duration{endpoint:export_csv}', ['p(95)<30000']],
  ]),
  summaryTrendStats: ['avg', 'med', 'p(90)', 'p(95)', 'p(99)', 'max', 'count'],
};

const pick = (list) => list[Math.floor(Math.random() * list.length)];
const between = (min, max) => min + Math.floor(Math.random() * (max - min + 1));

// A random CVE may be outside the viewer's part of the fleet: 404 is the right answer.
const outOfScope = (user, endpoint) => user.name === 'viewer' && endpoint === 'vulnerability';
const ok200 = http.expectedStatuses(200);
const ok200or404 = http.expectedStatuses(200, 404);

function request(user, endpoint, path) {
  return {
    method: 'GET',
    url: `${BASE}/api/v1/${path}`,
    params: {
      headers: { Cookie: user.cookie },
      tags: { endpoint, user: user.name },
      responseCallback: outOfScope(user, endpoint) ? ok200or404 : ok200,
    },
  };
}

function open(user, requests) {
  const responses = http.batch(requests.map(([endpoint, path]) => request(user, endpoint, path)));
  responses.forEach((res, index) => {
    const endpoint = requests[index][0];
    check(res, {
      [`${endpoint} answered`]: (r) =>
        r.status === 200 || (outOfScope(user, endpoint) && r.status === 404),
    });
  });
}

const PAGES = [
  // [weight, build(user) => [endpoint, path][]]
  [
    3,
    () => [
      ['overview', 'overview'],
      ['trends', 'trends?days=30'],
    ],
  ],
  [
    3,
    () => [
      ['findings', `findings?page=${between(1, 20)}&sort=-severity`],
      ['filter_options', 'filter-options'],
    ],
  ],
  [
    2,
    (user) => [
      [
        'findings_filtered',
        `findings?severity=CRITICAL,HIGH&fixable=true&clusterId=${pick(user.clusters)}&sort=packageName`,
      ],
    ],
  ],
  [2, () => [['findings_search', `findings?q=lib-synthetic-${between(0, 899)}`]]],
  [1, () => [['findings_image', `findings?imageId=${pick(IMAGES)}`]]],
  [
    2,
    () => [
      ['vulnerabilities', `vulnerabilities?page=${between(1, 10)}&sort=-severity`],
      ['filter_options', 'filter-options'],
    ],
  ],
  [1, () => [['vulnerabilities_filtered', 'vulnerabilities?severity=CRITICAL&sort=-occurrences']]],
  [2, () => [['vulnerability', `vulnerabilities/${pick(CVES)}`]]],
  [2, () => [['images', 'images?sort=-severity']]],
  [
    2,
    (user) => [
      ['cluster', `clusters/${pick(user.clusters)}`],
      ['trends', `trends?days=30&clusterId=${pick(user.clusters)}`],
    ],
  ],
];
const TOTAL_WEIGHT = PAGES.reduce((sum, [weight]) => sum + weight, 0);

export default function () {
  const base = pick(USERS);
  const user = { ...base, clusters: base.name === 'admin' ? CLUSTERS : VIEWER_CLUSTERS };
  let roll = Math.random() * TOTAL_WEIGHT;
  const page = PAGES.find(([weight]) => (roll -= weight) < 0) || PAGES[0];
  open(user, page[1](user));
  sleep(between(1, 3));
}

export function exportCsv() {
  const user = pick(USERS);
  // About 12,000 rows: critical findings of one cluster (EXPORT_MAX_ROWS caps the rest).
  const cluster = pick(user.name === 'admin' ? CLUSTERS : VIEWER_CLUSTERS);
  const res = http.get(
    `${BASE}/api/v1/findings/export.csv?severity=CRITICAL&clusterId=${cluster}`,
    {
      headers: { Cookie: user.cookie },
      tags: { endpoint: 'export_csv', user: user.name },
      timeout: '120s',
    },
  );
  check(res, { 'export_csv 200': (r) => r.status === 200 });
  sleep(10);
}
