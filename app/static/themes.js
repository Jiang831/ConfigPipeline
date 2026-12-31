(function () {
  const DEFAULT_STYLE = 'antigravity';
  const DEFAULT_SKIN = 'ag-nebula';
  const STORAGE_KEY = 'cp_ui_theme_v1';

  const STYLES = [
    {
      id: 'antigravity',
      name: '极夜星轨',
      radius: ['18px', '11px', '12px'],
      fontDisplay: '"SF Pro Display", "Segoe UI Variable Display", var(--font)',
      skins: [
        { id: 'ag-nebula', name: '星云靛', bg: '#070A12', a1: '#6366F1', a2: '#22D3EE', dark: true },
        { id: 'ag-quantum', name: '量子蓝', bg: '#060B14', a1: '#3B82F6', a2: '#06B6D4', dark: true },
        { id: 'ag-emerald', name: '极光翠', bg: '#06100E', a1: '#10B981', a2: '#34D399', dark: true },
        { id: 'ag-obsidian', name: '曜石金', bg: '#0B0A08', a1: '#F59E0B', a2: '#FBBF24', dark: true },
        { id: 'ag-crimson', name: '绯星红', bg: '#12070B', a1: '#F43F5E', a2: '#A855F7', dark: true },
        { id: 'ag-violet', name: '紫微星', bg: '#0B0714', a1: '#A855F7', a2: '#EC4899', dark: true },
        { id: 'ag-silver', name: '冰川银', bg: '#090D14', a1: '#94A3B8', a2: '#38BDF8', dark: true },
        { id: 'ag-cyan', name: '深海青', bg: '#051016', a1: '#06B6D4', a2: '#6366F1', dark: true },
        { id: 'ag-amber', name: '钛灰橙', bg: '#0C0D10', a1: '#FB923C', a2: '#F43F5E', dark: true },
        { id: 'ag-graphite', name: '石墨绿', bg: '#080D0B', a1: '#4ADE80', a2: '#2DD4BF', dark: true },
      ],
    },
    {
      id: 'daylight',
      name: '晴昼云境',
      radius: ['18px', '11px', '12px'],
      fontDisplay: '"SF Pro Display", "Segoe UI Variable Display", var(--font)',
      skins: [
        { id: 'dl-sky', name: '晴空蓝', bg: '#F4F7FB', a1: '#2563EB', a2: '#0EA5E9', dark: false },
        { id: 'dl-mist', name: '云雾紫', bg: '#F6F5FC', a1: '#7C3AED', a2: '#3B82F6', dark: false },
        { id: 'dl-mint', name: '薄荷晨露', bg: '#F1F9F6', a1: '#059669', a2: '#0D9488', dark: false },
        { id: 'dl-coral', name: '晨曦珊瑚', bg: '#FCF5F4', a1: '#E11D48', a2: '#F97316', dark: false },
        { id: 'dl-sun', name: '暖阳琥珀', bg: '#FBF8F1', a1: '#D97706', a2: '#EA580C', dark: false },
        { id: 'dl-celadon', name: '瓷白青釉', bg: '#F3F7F8', a1: '#0284C7', a2: '#0F766E', dark: false },
        { id: 'dl-sakura', name: '樱雪粉', bg: '#FCF4F7', a1: '#DB2777', a2: '#9333EA', dark: false },
        { id: 'dl-slate', name: '银灰极简', bg: '#F5F6F8', a1: '#1E293B', a2: '#475569', dark: false },
        { id: 'dl-sage', name: '鼠尾草绿', bg: '#F3F6F2', a1: '#15803D', a2: '#0D9488', dark: false },
        { id: 'dl-lavender', name: '薰衣草', bg: '#F5F3FB', a1: '#6D28D9', a2: '#2563EB', dark: false },
      ],
    },
    {
      id: 'aurora',
      name: '极光云端',
      radius: ['20px', '11px', '999px'],
      fontDisplay: '"SF Pro Display", "Segoe UI Variable Display", var(--font)',
      skins: [
        { id: 'au-indigo', name: '极光靛', bg: '#080C18', a1: '#6366F1', a2: '#06B6D4', dark: true },
        { id: 'au-emerald', name: '极光翠', bg: '#06110F', a1: '#10B981', a2: '#14B8A6', dark: true },
        { id: 'au-gold', name: '流光金', bg: '#100C08', a1: '#F59E0B', a2: '#F97316', dark: true },
        { id: 'au-cloud', name: '云端白', bg: '#F4F7FC', a1: '#2563EB', a2: '#0891B2', dark: false },
        { id: 'au-rose', name: '朝霞粉', bg: '#FCF5F7', a1: '#E11D48', a2: '#9333EA', dark: false },
        { id: 'au-nebula', name: '星云紫', bg: '#0C0818', a1: '#A855F7', a2: '#EC4899', dark: true },
        { id: 'au-glacier', name: '冰川青', bg: '#051118', a1: '#06B6D4', a2: '#3B82F6', dark: true },
        { id: 'au-flame', name: '绯红焰', bg: '#16080C', a1: '#F43F5E', a2: '#FB923C', dark: true },
        { id: 'au-dew', name: '晴翠露', bg: '#F1FAF7', a1: '#059669', a2: '#0284C7', dark: false },
        { id: 'au-dusk', name: '暮霭紫', bg: '#F6F4FD', a1: '#6D28D9', a2: '#2563EB', dark: false },
      ],
    },
    {
      id: 'default',
      name: '经典侧栏',
      radius: ['22px', '12px', '14px'],
      fontDisplay: 'var(--font)',
      skins: [
        { id: 'df-obsidian', name: '曜石黑', bg: '#0A0B0D', a1: '#E6C58A', a2: '#B89452', dark: true },
        { id: 'df-ocean', name: '深海蓝', bg: '#060A14', a1: '#5CC8FF', a2: '#3B82F6', dark: true },
        { id: 'df-night', name: '夜航', bg: '#0A0F1E', a1: '#5B8CFF', a2: '#8B5CF6', dark: true },
        { id: 'df-porcelain', name: '瓷白', bg: '#F4F1EA', a1: '#0B6B53', a2: '#0B506B', dark: false },
        { id: 'df-sky', name: '晴空蓝', bg: '#F3F6FC', a1: '#2F6BFF', a2: '#12A8E8', dark: false },
        { id: 'df-violet', name: '紫罗兰', bg: '#F5F4FB', a1: '#6777EF', a2: '#A65BE8', dark: false },
        { id: 'df-mint', name: '薄荷绿', bg: '#F1F7F4', a1: '#0A8463', a2: '#0B7C8C', dark: false },
        { id: 'df-orange', name: '暖橙红', bg: '#FBF5F1', a1: '#E8501F', a2: '#D92E63', dark: false },
        { id: 'df-fog', name: '雾蓝', bg: '#EEF1F4', a1: '#5B7FA6', a2: '#7D9BB8', dark: false },
        { id: 'df-bean', name: '豆绿', bg: '#F0F2EE', a1: '#4F7A53', a2: '#6E9472', dark: false },
        { id: 'df-oat', name: '燕麦', bg: '#F4F1EC', a1: '#8B6B4A', a2: '#A88967', dark: false },
        { id: 'df-lotus', name: '藕粉', bg: '#F4F0F1', a1: '#9E5B70', a2: '#B8788C', dark: false },
      ],
    },
    {
      id: 'matrix',
      name: '矩阵终端',
      radius: ['6px', '6px', '6px'],
      fontDisplay: 'var(--font-mono)',
      skins: [
        { id: 'mx-green', name: '荧光绿', bg: '#060A07', a1: '#22C55E', a2: '#10B981', dark: true },
        { id: 'mx-cyan', name: '赛博青', bg: '#050A10', a1: '#22D3EE', a2: '#38BDF8', dark: true },
        { id: 'mx-amber', name: '琥珀屏', bg: '#0C0905', a1: '#F59E0B', a2: '#FBBF24', dark: true },
        { id: 'mx-red', name: '赤红核', bg: '#0C0608', a1: '#F43F5E', a2: '#FB7185', dark: true },
        { id: 'mx-paper', name: '工程白', bg: '#EFF2F1', a1: '#0F766E', a2: '#1D4ED8', dark: false },
        { id: 'mx-purple', name: '量子紫', bg: '#090611', a1: '#A855F7', a2: '#C084FC', dark: true },
        { id: 'mx-blue', name: '深空蓝', bg: '#050812', a1: '#3B82F6', a2: '#60A5FA', dark: true },
        { id: 'mx-lime', name: '雷达黄绿', bg: '#080B05', a1: '#A3E635', a2: '#4ADE80', dark: true },
        { id: 'mx-silver', name: '钛银灰', bg: '#090A0C', a1: '#E2E8F0', a2: '#94A3B8', dark: true },
        { id: 'mx-blueprint', name: '蓝图白', bg: '#EDF2F9', a1: '#1D4ED8', a2: '#0284C7', dark: false },
      ],
    },
    {
      id: 'atelier',
      name: '浮岛画廊',
      radius: ['24px', '13px', '15px'],
      fontDisplay: '"Iowan Old Style", "Palatino Linotype", Georgia, "Songti SC", serif',
      skins: [
        { id: 'at-velvet', name: '丝绒夜', bg: '#110E12', a1: '#E4A87C', a2: '#D47A92', dark: true },
        { id: 'at-sand', name: '暖沙金', bg: '#F5F0E8', a1: '#B45309', a2: '#D97706', dark: false },
        { id: 'at-matcha', name: '抹茶庭', bg: '#EFF3EC', a1: '#3F6212', a2: '#4D7C0F', dark: false },
        { id: 'at-sakura', name: '樱雾粉', bg: '#F9F0F3', a1: '#BE185D', a2: '#DB2777', dark: false },
        { id: 'at-ink', name: '水墨青', bg: '#EEF2F6', a1: '#1E40AF', a2: '#0369A1', dark: false },
        { id: 'at-terra', name: '赤陶橘', bg: '#F9F2ED', a1: '#C2410C', a2: '#EA580C', dark: false },
        { id: 'at-iris', name: '鸢尾紫', bg: '#F4F1FA', a1: '#6D28D9', a2: '#9333EA', dark: false },
        { id: 'at-mocha', name: '浓咖夜', bg: '#120E0C', a1: '#E6B88A', a2: '#D49B6A', dark: true },
        { id: 'at-mid', name: '午夜蓝', bg: '#0B0F19', a1: '#93C5FD', a2: '#A5B4FC', dark: true },
        { id: 'at-pine', name: '松林暗绿', bg: '#0A120E', a1: '#86EFAC', a2: '#6EE7B7', dark: true },
      ],
    },
    {
      id: 'clay',
      name: '新拟物软陶',
      radius: ['26px', '14px', '18px'],
      fontDisplay: 'var(--font)',
      skins: [
        { id: 'cl-peach', name: '蜜桃奶霜', bg: '#FAF3EE', a1: '#E05A3A', a2: '#F08A4B', dark: false },
        { id: 'cl-taro', name: '芋泥星云', bg: '#F5F1FA', a1: '#7C4DFF', a2: '#B36BFF', dark: false },
        { id: 'cl-pistachio', name: '开心果酪', bg: '#F1F6EE', a1: '#3D8B40', a2: '#14967F', dark: false },
        { id: 'cl-salt', name: '海盐冰蓝', bg: '#EEF5FA', a1: '#1E78D6', a2: '#0FA3B1', dark: false },
        { id: 'cl-berry', name: '树莓慕斯', bg: '#FAF0F4', a1: '#D62868', a2: '#E85D75', dark: false },
        { id: 'cl-butter', name: '海盐黄油', bg: '#FAF6EC', a1: '#B86B11', a2: '#D98A1C', dark: false },
        { id: 'cl-cocoa', name: '可可陶泥', bg: '#171210', a1: '#F29E6D', a2: '#E67A5B', dark: true },
        { id: 'cl-cloud', name: '深灰云泥', bg: '#11151C', a1: '#7AB8FF', a2: '#6EE7B7', dark: true },
        { id: 'cl-plum', name: '晚梅夜陶', bg: '#18111B', a1: '#F48FB1', a2: '#CE93D8', dark: true },
        { id: 'cl-uji', name: '宇治暗陶', bg: '#0F1713', a1: '#6EE7B7', a2: '#A7F3D0', dark: true },
      ],
    },
    {
      id: 'swiss',
      name: '瑞士网格',
      radius: ['8px', '6px', '6px'],
      fontDisplay: 'var(--font)',
      skins: [
        { id: 'sw-vermilion', name: '朱红国际', bg: '#F6F5F0', a1: '#D92B1E', a2: '#111827', dark: false },
        { id: 'sw-bauhaus', name: '包豪斯蓝', bg: '#F3F5F8', a1: '#0047AB', a2: '#1D4ED8', dark: false },
        { id: 'sw-zurich', name: '苏黎世绿', bg: '#F2F5F2', a1: '#0B6E4F', a2: '#15803D', dark: false },
        { id: 'sw-geneva', name: '日内瓦黄', bg: '#F7F5EE', a1: '#B45309', a2: '#92400E', dark: false },
        { id: 'sw-basel', name: '巴塞尔酒红', bg: '#F6F2F3', a1: '#881337', a2: '#BE123C', dark: false },
        { id: 'sw-lead', name: '铅字纯黑', bg: '#F4F4F5', a1: '#18181B', a2: '#3F3F46', dark: false },
        { id: 'sw-silver', name: '暗房银盐', bg: '#0C0C0E', a1: '#F4F4F5', a2: '#A1A1AA', dark: true },
        { id: 'sw-signal', name: '夜航信号橙', bg: '#0E0F12', a1: '#FF5A1F', a2: '#FB923C', dark: true },
        { id: 'sw-alpine', name: '阿尔卑斯蓝', bg: '#0A0E14', a1: '#60A5FA', a2: '#93C5FD', dark: true },
        { id: 'sw-davos', name: '达沃斯冷杉', bg: '#09100D', a1: '#34D399', a2: '#A7F3D0', dark: true },
      ],
    },
    {
      id: 'luxe',
      name: '黑金奢品',
      radius: ['16px', '9px', '10px'],
      fontDisplay: 'var(--font)',
      skins: [
        { id: 'lx-champagne', name: '香槟黑金', bg: '#090807', a1: '#D4AF37', a2: '#F3E5AB', dark: true },
        { id: 'lx-rose', name: '玫瑰曜金', bg: '#0D090A', a1: '#E5A999', a2: '#F4C4B4', dark: true },
        { id: 'lx-platinum', name: '铂金星芒', bg: '#0A0C0F', a1: '#CBD5E1', a2: '#94A3B8', dark: true },
        { id: 'lx-emerald', name: '祖母绿金', bg: '#060D0A', a1: '#34D399', a2: '#D4AF37', dark: true },
        { id: 'lx-royal', name: '皇家蓝宝', bg: '#060913', a1: '#60A5FA', a2: '#E2C178', dark: true },
        { id: 'lx-ruby', name: '鸽血红宝', bg: '#100709', a1: '#FB7185', a2: '#E5B869', dark: true },
        { id: 'lx-bronze', name: '古法青铜', bg: '#0C0A08', a1: '#CD853F', a2: '#E6A96F', dark: true },
        { id: 'lx-ivory', name: '象牙鎏金', bg: '#F8F5EE', a1: '#9A6E1F', a2: '#B8860B', dark: false },
        { id: 'lx-pearl', name: '母贝银辉', bg: '#F4F6F9', a1: '#334155', a2: '#64748B', dark: false },
        { id: 'lx-cashmere', name: '羊绒暖金', bg: '#F6F1EB', a1: '#854D27', a2: '#B45309', dark: false },
      ],
    },
    {
      id: 'cyber',
      name: '赛博机甲',
      radius: ['10px', '6px', '6px'],
      fontDisplay: 'var(--font)',
      skins: [
        { id: 'cy-volt', name: '边缘电黄', bg: '#090A0F', a1: '#FCEE0A', a2: '#00F0FF', dark: true },
        { id: 'cy-sunset', name: '霓虹日落', bg: '#0D0616', a1: '#FF2A85', a2: '#00E5FF', dark: true },
        { id: 'cy-eva', name: '初号紫绿', bg: '#0B0714', a1: '#A855F7', a2: '#39FF14', dark: true },
        { id: 'cy-laser', name: '激光品红', bg: '#0F0610', a1: '#F43F5E', a2: '#A855F7', dark: true },
        { id: 'cy-plasma', name: '等离子蓝', bg: '#050B16', a1: '#00D4FF', a2: '#3B82F6', dark: true },
        { id: 'cy-acid', name: '酸液荧光', bg: '#070D08', a1: '#A3E635', a2: '#10B981', dark: true },
        { id: 'cy-blaze', name: '赤焰机甲', bg: '#110707', a1: '#FF4D2A', a2: '#FFB800', dark: true },
        { id: 'cy-glacier', name: '冰川白甲', bg: '#EEF3F9', a1: '#0284C7', a2: '#6366F1', dark: false },
        { id: 'cy-unicorn', name: '独角兽白', bg: '#F6F1F8', a1: '#DB2777', a2: '#7C3AED', dark: false },
        { id: 'cy-titan', name: '钛白橙甲', bg: '#F3F4F6', a1: '#EA580C', a2: '#0284C7', dark: false },
      ],
    },
    {
      id: 'zen',
      name: '自然禅意',
      radius: ['20px', '11px', '13px'],
      fontDisplay: 'var(--font)',
      skins: [
        { id: 'zn-bamboo', name: '竹林听风', bg: '#F2F4EE', a1: '#3A6B4C', a2: '#5C8D6E', dark: false },
        { id: 'zn-hinoki', name: '桧木暖香', bg: '#F6F1E9', a1: '#8C5A32', a2: '#B07B50', dark: false },
        { id: 'zn-celadon', name: '汝窑天青', bg: '#EDF3F2', a1: '#2E6F73', a2: '#4D8E92', dark: false },
        { id: 'zn-ink', name: '宣纸水墨', bg: '#F4F2ED', a1: '#2F3640', a2: '#57606F', dark: false },
        { id: 'zn-lotus', name: '枯荷微粉', bg: '#F6F0F1', a1: '#8E4A5E', a2: '#AC6B7E', dark: false },
        { id: 'zn-indigo', name: '蓝染古布', bg: '#EEF1F6', a1: '#274472', a2: '#41679B', dark: false },
        { id: 'zn-moss', name: '苔庭夜雨', bg: '#0D120F', a1: '#86C59C', a2: '#A3D9B5', dark: true },
        { id: 'zn-stone', name: '玄石枯山', bg: '#10100F', a1: '#D6C7B2', a2: '#B5A48B', dark: true },
        { id: 'zn-river', name: '寒江月影', bg: '#0B1017', a1: '#93B8D8', a2: '#B4CFE6', dark: true },
        { id: 'zn-incense', name: '沉香夜炉', bg: '#14100E', a1: '#E2B48A', a2: '#C8966C', dark: true },
      ],
    },
  ];

  function hexToRgb(hex) {
    const h = hex.replace('#', '');
    const n = parseInt(h, 16);
    return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
  }

  function rgba(hex, alpha) {
    const [r, g, b] = hexToRgb(hex);
    return `rgba(${r}, ${g}, ${b}, ${alpha})`;
  }

  function mix(hex, targetHex, ratio) {
    const [r1, g1, b1] = hexToRgb(hex);
    const [r2, g2, b2] = hexToRgb(targetHex);
    const r = Math.round(r1 + (r2 - r1) * ratio);
    const g = Math.round(g1 + (g2 - g1) * ratio);
    const b = Math.round(b1 + (b2 - b1) * ratio);
    return `rgb(${r}, ${g}, ${b})`;
  }

  function luminance(hex) {
    const [r, g, b] = hexToRgb(hex).map((c) => c / 255);
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  }

  function findStyle(styleId) {
    return STYLES.find((s) => s.id === styleId) || STYLES[0];
  }

  function findSkin(styleObj, skinId) {
    return styleObj.skins.find((k) => k.id === skinId) || styleObj.skins[0];
  }

  function applyTheme(styleId, skinId, saveLocal = true) {
    const style = findStyle(styleId);
    const skin = findSkin(style, skinId);
    const root = document.documentElement;
    root.dataset.style = style.id;
    root.dataset.skin = skin.id;
    root.dataset.theme = skin.dark ? 'dark' : 'light';
    root.dataset.bsTheme = skin.dark ? 'dark' : 'light';

    const s = root.style;
    s.setProperty('--bg', skin.bg);
    s.setProperty('--bg-nav', rgba(skin.bg, skin.dark ? 0.80 : 0.82));
    s.setProperty('--surface', skin.dark ? mix(skin.bg, '#FFFFFF', 0.045) : '#FFFFFF');
    s.setProperty('--surface-2', skin.dark ? mix(skin.bg, '#FFFFFF', 0.085) : mix(skin.bg, '#000000', 0.035));
    s.setProperty('--line', skin.dark ? 'rgba(255, 255, 255, 0.11)' : 'rgba(15, 23, 42, 0.10)');
    s.setProperty('--line-2', skin.dark ? 'rgba(255, 255, 255, 0.22)' : 'rgba(15, 23, 42, 0.20)');
    s.setProperty('--text', skin.dark ? '#F1F5F9' : '#0F172A');
    s.setProperty('--text-2', skin.dark ? '#94A3B8' : '#475569');
    s.setProperty('--text-muted', skin.dark ? '#64748B' : '#94A3B8');
    s.setProperty('--accent', skin.a1);
    s.setProperty('--accent-2', skin.a2);
    s.setProperty('--accent-soft', rgba(skin.a1, skin.dark ? 0.16 : 0.11));
    s.setProperty('--accent-text', skin.dark ? mix(skin.a1, '#FFFFFF', 0.22) : skin.a1);
    s.setProperty('--accent-shadow', rgba(skin.a1, 0.34));
    s.setProperty('--btn-bg', `linear-gradient(135deg, ${skin.a1}, ${skin.a2})`);
    s.setProperty('--btn-text', luminance(skin.a1) > 0.68 ? '#0F172A' : '#FFFFFF');
    s.setProperty('--aurora-1', rgba(skin.a1, skin.dark ? 0.18 : 0.14));
    s.setProperty('--aurora-2', rgba(skin.a2, skin.dark ? 0.14 : 0.11));
    s.setProperty('--panel-shadow', skin.dark ? '0 18px 42px -22px rgba(0,0,0,0.70)' : '0 16px 38px -22px rgba(15,23,42,0.14)');
    s.setProperty('--pop-shadow', skin.dark ? '0 24px 64px -18px rgba(0,0,0,0.80)' : '0 24px 60px -20px rgba(15,23,42,0.22)');
    s.setProperty('--radius', style.radius[0]);
    s.setProperty('--radius-s', style.radius[1]);
    s.setProperty('--radius-btn', style.radius[2]);
    s.setProperty('--font-display', style.fontDisplay);

    if (saveLocal) {
      try {
        localStorage.setItem(STORAGE_KEY, JSON.stringify({ style: style.id, skin: skin.id }));
      } catch (_e) {}
    }
    return { style: style.id, skin: skin.id };
  }

  function loadSaved() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (raw) {
        const obj = JSON.parse(raw);
        if (obj && obj.style) return obj;
      }
    } catch (_e) {}
    return { style: DEFAULT_STYLE, skin: DEFAULT_SKIN };
  }

  function mountPicker(triggerEl, onChange) {
    if (!triggerEl) return;
    let pop = document.getElementById('cp-theme-popover');
    if (!pop) {
      pop = document.createElement('div');
      pop.id = 'cp-theme-popover';
      pop.className = 'cp-theme-pop d-none';
      pop.setAttribute('role', 'dialog');
      document.body.appendChild(pop);
    }

    function render() {
      const cur = loadSaved();
      const curStyle = findStyle(cur.style);
      const curSkin = findSkin(curStyle, cur.skin);

      const styleTabs = STYLES.map(
        (st) => `<button type="button" class="cp-style-tab ${st.id === curStyle.id ? 'active' : ''}" data-style="${st.id}">${st.name}</button>`
      ).join('');

      const skinBtns = curStyle.skins
        .map(
          (sk) => `
          <button type="button" class="cp-skin-btn ${sk.id === curSkin.id ? 'active' : ''}" data-skin="${sk.id}">
            <span class="cp-swatch" style="background:linear-gradient(135deg, ${sk.bg} 0% 46%, ${sk.a1} 46% 76%, ${sk.a2} 76% 100%);"></span>
            <span class="text-truncate">${sk.name}</span>
          </button>`
        )
        .join('');

      pop.innerHTML = `
        <div class="d-flex align-items-center justify-content-between mb-2">
          <span class="fw-semibold small">外观与主题 · 11×10</span>
          <button type="button" class="btn btn-sm btn-link text-decoration-none p-0 small" id="cp-theme-reset">恢复默认</button>
        </div>
        <div class="small text-secondary mb-1">外观风格（${STYLES.length} 种）</div>
        <div class="cp-style-grid mb-3">${styleTabs}</div>
        <div class="small text-secondary mb-1">${curStyle.name} · 主题配色（${curStyle.skins.length} 色）</div>
        <div class="cp-skin-grid">${skinBtns}</div>
      `;

      pop.querySelectorAll('.cp-style-tab').forEach((btn) => {
        btn.addEventListener('click', () => {
          const st = findStyle(btn.dataset.style);
          const applied = applyTheme(st.id, st.skins[0].id, true);
          render();
          if (onChange) onChange(applied);
        });
      });

      pop.querySelectorAll('.cp-skin-btn').forEach((btn) => {
        btn.addEventListener('click', () => {
          const applied = applyTheme(curStyle.id, btn.dataset.skin, true);
          render();
          if (onChange) onChange(applied);
        });
      });

      pop.querySelector('#cp-theme-reset').addEventListener('click', () => {
        const applied = applyTheme(DEFAULT_STYLE, DEFAULT_SKIN, true);
        render();
        if (onChange) onChange(applied);
      });
    }

    triggerEl.addEventListener('click', (e) => {
      e.stopPropagation();
      render();
      pop.classList.toggle('d-none');
    });

    document.addEventListener('click', (e) => {
      if (!pop.classList.contains('d-none') && !pop.contains(e.target) && !triggerEl.contains(e.target)) {
        pop.classList.add('d-none');
      }
    });
  }

  const initial = loadSaved();
  applyTheme(initial.style, initial.skin, false);

  window.CPThemes = {
    STYLES,
    DEFAULT_STYLE,
    DEFAULT_SKIN,
    applyTheme,
    loadSaved,
    mountPicker,
  };
})();
