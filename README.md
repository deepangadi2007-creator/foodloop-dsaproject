# FoodLoop

FoodLoop is a responsive food redistribution app built with React, Vite, and Supabase. It supports donor and receiver accounts, live food listings, image uploads, request approval, and handover completion.

## Run locally

1. Copy `.env.example` to `.env` and add the Supabase project URL and anon/public key.
2. In the Supabase SQL Editor, run [`supabase/schema.sql`](supabase/schema.sql).
3. In Supabase Authentication settings, configure the site URL and allowed redirect URLs for the local app. Email confirmation can remain enabled; new users will be asked to confirm before logging in.
4. Install dependencies and start Vite:

   ```sh
   npm install
   npm run dev
   ```

The frontend uses only the Supabase anon key. Database writes are protected by RLS and the request approval/completion RPC functions. Never place a service-role key in `.env` or frontend code.

## Request workflow

- Donors register, post a donation, and receive an available listing.
- Receivers browse/filter available listings and send a request.
- A partial unique database index permits one pending or accepted request per donation.
- Donors accept/reject through `respond_to_food_request`; acceptance atomically reserves the donation.
- Donors complete the handover through `complete_food_handover`; the receiver then sees the completed request in history.

Food image uploads go to the public `food-images` bucket. Uploads are restricted to authenticated donor accounts and the user's own folder.
