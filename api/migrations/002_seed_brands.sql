INSERT INTO brand_watchlist (slug, name, category, official_domains, keywords, aliases)
VALUES
    ('maybank2u', 'Maybank2u', 'bank',
     ARRAY['maybank2u.com.my', 'maybank.com.my', 'maybank.com'],
     ARRAY['maybank2u', 'maybank', 'm2u', 'mae'],
     ARRAY['maybank2u-my', 'm2u-secure', 'maybank-mae']),

    ('cimb-clicks', 'CIMB Clicks', 'bank',
     ARRAY['cimbclicks.com.my', 'cimb.com.my', 'cimb.com'],
     ARRAY['cimbclicks', 'cimb', 'octocimb'],
     ARRAY['cimb-clicks', 'cimb-octo', 'cimbmy']),

    ('rhb', 'RHB Bank', 'bank',
     ARRAY['rhbgroup.com', 'rhb.com.my'],
     ARRAY['rhbgroup', 'rhbbank', 'rhbnow'],
     ARRAY['rhb-online', 'rhb-my']),

    ('public-bank', 'Public Bank', 'bank',
     ARRAY['pbebank.com', 'publicbank.com.my'],
     ARRAY['pbebank', 'publicbank', 'pbe'],
     ARRAY['pbe-bank', 'public-bank']),

    ('hong-leong', 'Hong Leong Bank', 'bank',
     ARRAY['hongleongconnect.my', 'hlb.com.my'],
     ARRAY['hongleongconnect', 'hongleong', 'hlbconnect'],
     ARRAY['hlb-connect', 'hong-leong']),

    ('ocbc', 'OCBC Bank', 'bank',
     ARRAY['ocbc.com.my', 'ocbc.com'],
     ARRAY['ocbc', 'ocbcbank', 'ocbcmy'],
     ARRAY['ocbc-online', 'ocbc-my']),

    ('touchngo', 'Touch ''n Go', 'ewallet',
     ARRAY['touchngo.com.my', 'tngdigital.com.my'],
     ARRAY['touchngo', 'tngdigital', 'tngewallet', 'tng'],
     ARRAY['tng-ewallet', 'touch-n-go', 'emadani-tng']),

    ('poslaju', 'PosLaju', 'courier',
     ARRAY['pos.com.my', 'poslaju.com.my', 'tracking.pos.com.my'],
     ARRAY['poslaju', 'posmalaysia', 'pos-laju'],
     ARRAY['poslaju-track', 'poslaju-my', 'pos-parcel']),

    ('jnt', 'J&T Express', 'courier',
     ARRAY['jtexpress.my', 'jtexpress.com'],
     ARRAY['jtexpress', 'jntexpress', 'jnt'],
     ARRAY['jt-express', 'jnt-my', 'jnt-parcel']),

    ('shopee', 'Shopee', 'ecommerce',
     ARRAY['shopee.com.my', 'shopee.my', 'shopeepay.com.my'],
     ARRAY['shopee', 'shopeepay', 'shopeemy'],
     ARRAY['shopee-my', 'shopee-reward', 'shopee-claim']),

    ('lazada', 'Lazada', 'ecommerce',
     ARRAY['lazada.com.my', 'lazada.com'],
     ARRAY['lazada', 'lazadamy', 'lazwallet'],
     ARRAY['lazada-my', 'lazada-reward']),

    ('lhdn', 'LHDN (HASiL)', 'gov',
     ARRAY['hasil.gov.my', 'mytax.hasil.gov.my', 'bantuantunai.hasil.gov.my'],
     ARRAY['lhdn', 'lhdnm', 'hasil', 'mytax', 'bantuantunai'],
     ARRAY['lhdn-gov', 'hasil-my', 'str-hasil', 'refund-lhdn']),

    ('jpj', 'JPJ Malaysia', 'gov',
     ARRAY['jpj.gov.my', 'myjpj.jpj.gov.my'],
     ARRAY['jpj', 'myjpj', 'mysikap'],
     ARRAY['jpj-gov', 'saman-jpj', 'lesen-jpj']),

    ('mcmc', 'MCMC (SKMM)', 'gov',
     ARRAY['mcmc.gov.my', 'skmm.gov.my'],
     ARRAY['mcmc', 'skmm'],
     ARRAY['mcmc-gov', 'skmm-my']),

    ('pdrm', 'PDRM (Polis Diraja Malaysia)', 'gov',
     ARRAY['rmp.gov.my', 'mybayar.rmp.gov.my'],
     ARRAY['pdrm', 'rmp', 'mybayar', 'semakmule'],
     ARRAY['pdrm-gov', 'saman-pdrm', 'mybayar-saman'])
ON CONFLICT (slug) DO UPDATE SET
    name = EXCLUDED.name,
    category = EXCLUDED.category,
    official_domains = EXCLUDED.official_domains,
    keywords = EXCLUDED.keywords,
    aliases = EXCLUDED.aliases;
