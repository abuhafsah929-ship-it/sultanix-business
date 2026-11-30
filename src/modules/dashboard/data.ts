export interface DashboardMetric {
  label: string
  value: number
  display: 'currency' | 'number'
  change: number
  comparison: string
  icon: 'sales' | 'orders' | 'customers' | 'stock'
}

/** Explicitly synthetic sample figures for the initial product foundation. */
export const dashboardMetrics: readonly DashboardMetric[] = [
  { label: 'Gross sales', value: 4829000, display: 'currency', change: 12.8, comparison: 'vs. previous 7 days', icon: 'sales' },
  { label: 'Orders', value: 382, display: 'number', change: 8.2, comparison: 'vs. previous 7 days', icon: 'orders' },
  { label: 'New customers', value: 64, display: 'number', change: 4.6, comparison: 'vs. previous 7 days', icon: 'customers' },
  { label: 'Low stock items', value: 12, display: 'number', change: -2.4, comparison: 'vs. previous 7 days', icon: 'stock' },
]

export const revenueTrend = [
  { day: 'Mon', amount: 26 },
  { day: 'Tue', amount: 34 },
  { day: 'Wed', amount: 30 },
  { day: 'Thu', amount: 48 },
  { day: 'Fri', amount: 42 },
  { day: 'Sat', amount: 66 },
  { day: 'Sun', amount: 58 },
] as const

export const orderBreakdown = [
  { label: 'Completed', value: 248, color: '#187b69' },
  { label: 'Processing', value: 86, color: '#c6a45c' },
  { label: 'Cancelled', value: 48, color: '#e1e7ed' },
] as const

export const topProducts = [
  { name: 'Everyday Tote', category: 'Accessories', units: 142, revenue: 1278000, color: 'sand', initials: 'ET' },
  { name: 'Studio Bottle', category: 'Home & living', units: 96, revenue: 864000, color: 'mint', initials: 'SB' },
  { name: 'Canvas Weekender', category: 'Accessories', units: 74, revenue: 740000, color: 'blue', initials: 'CW' },
] as const

export const recentOrders = [
  { reference: 'SX-2084', customer: 'Maya Okafor', date: 'Today, 10:42 am', amount: 84500, status: 'Completed' },
  { reference: 'SX-2083', customer: 'Daniel Mensah', date: 'Today, 9:18 am', amount: 126000, status: 'Processing' },
  { reference: 'SX-2082', customer: 'Aisha Bello', date: 'Yesterday, 4:06 pm', amount: 39200, status: 'Completed' },
  { reference: 'SX-2081', customer: 'Noah Adeyemi', date: 'Yesterday, 2:51 pm', amount: 216500, status: 'Processing' },
] as const
